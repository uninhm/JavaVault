import java.io.DataInputStream;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Given a path, this class administrates the possible operations
 * on the files contained on that folder, corresponding to a user's files.
 */
class Vault {
    private static final ConcurrentMap<Path, Object> QUOTA_LOCKS = new ConcurrentHashMap<>();
    private static final Set<String> ACTIVE_REKEYS = ConcurrentHashMap.newKeySet();

    private final Path path;
    private final Object quotaLock;

    public Vault(Path path) throws IOException {
        this.path = path.toAbsolutePath().normalize();

        Files.createDirectories(this.path);
        this.quotaLock = QUOTA_LOCKS.computeIfAbsent(this.path, ignored -> new Object());
    }
    
    public Vault(String username) throws IOException {
        this(Path.of(AppConfig.vaultsDir()).resolve(username));
    }

    public Path getPath() {
        return this.path;
    }

    public Path getFilePath(String filename) {
        Path target = path.resolve(filename).normalize();

        // Prevent directory traversal attacks by ensuring the resolved path is within the vault directory
        if (!path.equals(target.getParent()))
            throw new IllegalArgumentException("Invalid file name");

        return target;
    }

    public byte[] getFileContent(String filename) throws IOException {
        synchronized (quotaLock) {
            return Files.readAllBytes(this.getFilePath(filename));
        }
    }

    public void delete(String filename) throws IOException {
        synchronized (quotaLock) {
            Files.delete(this.getFilePath(filename));
        }
    }

    /**
     * Copies an encrypted file to another user's vault, enforcing the recipient's
     * individual-file limit and storage quota.
     */
    void copyFileTo(Vault destination, String filename, long maximumFileSize, long storageQuota)
            throws IOException {
        if (destination == this) {
            throw new IllegalArgumentException("A file cannot be shared with the same account");
        }
        Path sourceFile = getFilePath(filename);
        Path destinationFile = destination.getFilePath(filename);
        Object firstLock = path.toString().compareTo(destination.path.toString()) < 0
                ? quotaLock : destination.quotaLock;
        Object secondLock = firstLock == quotaLock ? destination.quotaLock : quotaLock;
        synchronized (firstLock) {
            synchronized (secondLock) {
                if (!Files.isRegularFile(sourceFile)) {
                    throw new java.nio.file.NoSuchFileException(sourceFile.toString());
                }
                long fileSize = Files.size(sourceFile);
                if (fileSize > maximumFileSize) {
                    throw new FileTooLargeException(fileSize, maximumFileSize);
                }
                long used = destination.getStorageUsageBytes();
                if (fileSize > storageQuota - Math.min(storageQuota, used)) {
                    throw new StorageQuotaExceededException(storageQuota);
                }
                try {
                    Files.copy(sourceFile, destinationFile);
                } catch (java.nio.file.FileAlreadyExistsException exception) {
                    throw exception;
                } catch (IOException exception) {
                    try {
                        Files.deleteIfExists(destinationFile);
                    } catch (IOException cleanupFailure) {
                        exception.addSuppressed(cleanupFailure);
                    }
                    throw exception;
                }
            }
        }
    }

    /**
     * Receives a file only when the individual file limit and remaining
     * account quota both permit storing its complete packet.
     */
    public String receiveFile(DataInputStream in, long maximumFileSize, long storageQuota)
            throws IOException {
        synchronized (quotaLock) {
            long used = getStorageUsageBytes();
            long remainingQuota = Math.max(0, storageQuota - used);
            long allowedSize = Math.min(maximumFileSize, remainingQuota);
            try {
                return new FileReceiver(in, allowedSize).receive(path);
            } catch (FileTooLargeException exception) {
                if (exception.fileSizeBytes() > maximumFileSize) {
                    throw exception;
                }
                throw new StorageQuotaExceededException(storageQuota);
            }
        }
    }

    /** Returns the total size of regular files stored in the account vault. */
    public long getStorageUsageBytes() throws IOException {
        synchronized (quotaLock) {
            long total = 0;
            try (var files = Files.list(path)) {
                for (Path file : files.toList()) {
                    if (Files.isRegularFile(file)) {
                        total = Math.addExact(total, Files.size(file));
                    }
                }
            } catch (ArithmeticException exception) {
                throw new IOException("Vault storage usage exceeds the supported size range", exception);
            }
            return total;
        }
    }

    public List<String> listFiles() throws IOException {
        synchronized (quotaLock) {
            try (var files = Files.list(this.path)) {
                return files
                        .map(Path::getFileName)
                        .map(Path::toString)
                        .sorted()
                        .collect(Collectors.toList());
            }
        }
    }

    Object operationLock() {
        return quotaLock;
    }

    List<String> listFilesFrom(Path directory) throws IOException {
        return listNames(directory);
    }

    Path createRekeyStagingDirectory(String migrationId) throws IOException {
        validateMigrationId(migrationId);
        Path staging = migrationPath(migrationId, "staging");
        Files.createDirectory(staging);
        ACTIVE_REKEYS.add(migrationId);
        return staging;
    }

    void discardRekeyStagingDirectory(Path staging) throws IOException {
        Path normalized = staging.toAbsolutePath().normalize();
        if (!normalized.getParent().equals(path.getParent())
                || !normalized.getFileName().toString().startsWith(
                        ".javatvault-rekey-" + path.getFileName() + "-")) {
            throw new IOException("Invalid vault re-encryption staging directory");
        }
        synchronized (quotaLock) {
            try {
                deleteTreeIfExists(normalized);
            } finally {
                String name = normalized.getFileName().toString();
                String prefix = ".javatvault-rekey-" + path.getFileName() + "-";
                if (name.startsWith(prefix) && name.endsWith("-staging")) {
                    ACTIVE_REKEYS.remove(name.substring(prefix.length(), name.length() - "-staging".length()));
                }
            }
        }
    }

    /**
     * Replaces the vault with a complete re-encrypted copy and commits the password
     * update while vault operations are blocked. Existing files are restored if
     * the credential update fails.
     */
    AuthenticationResult replaceRekeyedFiles(Path staging, String migrationId,
            Supplier<AuthenticationResult> credentialCommit) throws IOException {
        validateMigrationId(migrationId);
        synchronized (quotaLock) {
            Path expectedStaging = migrationPath(migrationId, "staging");
            if (!staging.toAbsolutePath().normalize().equals(expectedStaging)) {
                throw new IOException("Invalid vault re-encryption staging directory");
            }
            if (!Files.isDirectory(staging)) {
                throw new IOException("Vault re-encryption staging directory is missing");
            }

            List<String> currentFiles = listFiles();
            List<String> stagedFiles = listNames(staging);
            if (!currentFiles.equals(stagedFiles)) {
                throw new IOException("Vault contents changed during password update");
            }
            if (directorySize(staging) > AppConfig.maxVaultStorageBytes()) {
                throw new StorageQuotaExceededException(AppConfig.maxVaultStorageBytes());
            }

            Path backup = migrationPath(migrationId, "backup");
            moveDirectory(path, backup);
            try {
                moveDirectory(staging, path);
            } catch (IOException exception) {
                restoreBackup(backup, null, exception);
                throw exception;
            }

            AuthenticationResult result;
            try {
                result = credentialCommit.get();
            } catch (RuntimeException exception) {
                restoreBackup(backup, staging, exception);
                throw new IOException("Could not commit password update", exception);
            }
            if (result != AuthenticationResult.AUTHENTICATED) {
                restoreBackup(backup, staging, null);
                return result;
            }

            try {
                deleteTree(backup);
            } catch (IOException cleanupFailure) {
                System.err.println("Vault password updated; old encrypted vault backup retained at "
                        + backup + ": " + cleanupFailure.getMessage());
            }
            return result;
        }
    }

    /**
     * Replaces the Vault with an empty directory and commits reset credentials as one recoverable swap.
     */
    AuthenticationResult clearAfterPasswordReset(Path staging, String migrationId,
            Supplier<AuthenticationResult> credentialCommit) throws IOException {
        validateMigrationId(migrationId);
        synchronized (quotaLock) {
            Path expectedStaging = migrationPath(migrationId, "staging");
            if (!staging.toAbsolutePath().normalize().equals(expectedStaging)
                    || !Files.isDirectory(staging)) {
                throw new IOException("Invalid password reset staging directory");
            }
            try (var contents = Files.list(staging)) {
                if (contents.findAny().isPresent()) {
                    throw new IOException("Password reset staging directory must be empty");
                }
            }

            Path backup = migrationPath(migrationId, "backup");
            moveDirectory(path, backup);
            try {
                moveDirectory(staging, path);
            } catch (IOException exception) {
                restoreBackup(backup, null, exception);
                throw exception;
            }

            AuthenticationResult result;
            try {
                result = credentialCommit.get();
            } catch (RuntimeException exception) {
                restoreBackup(backup, staging, exception);
                throw new IOException("Could not commit password reset", exception);
            }
            if (result != AuthenticationResult.AUTHENTICATED) {
                restoreBackup(backup, staging, null);
                return result;
            }

            try {
                deleteTree(backup);
            } catch (IOException cleanupFailure) {
                System.err.println("Password reset completed; old vault backup retained at "
                        + backup + ": " + cleanupFailure.getMessage());
            }
            return result;
        }
    }

    /**
     * Recovers interrupted vault swaps using the migration ID committed with the
     * account credentials in SQLite.
     */
    void recoverRekeyMigrations(String committedMigrationId) throws IOException {
        synchronized (quotaLock) {
            Path parent = path.getParent();
            String prefix = ".javatvault-rekey-" + path.getFileName() + "-";
            List<Path> entries;
            try (var children = Files.list(parent)) {
                entries = children.filter(entry -> entry.getFileName().toString().startsWith(prefix)).toList();
            }

            for (Path entry : entries) {
                String name = entry.getFileName().toString();
                String suffix;
                if (name.endsWith("-backup")) {
                    suffix = "-backup";
                } else if (name.endsWith("-staging")) {
                    suffix = "-staging";
                } else {
                    continue;
                }
                String migrationId = name.substring(prefix.length(), name.length() - suffix.length());
                if (!isMigrationId(migrationId)) {
                    continue;
                }
                Path backup = migrationPath(migrationId, "backup");
                Path staging = migrationPath(migrationId, "staging");
                if (Files.exists(backup)) {
                    if (migrationId.equals(committedMigrationId)) {
                        if (!Files.isDirectory(path)) {
                            throw new IOException("Committed vault re-encryption is missing its new vault");
                        }
                        deleteTree(backup);
                    } else {
                        if (Files.exists(path)) {
                            deleteTree(path);
                        }
                        moveDirectory(backup, path);
                    }
                    deleteTreeIfExists(staging);
                    ACTIVE_REKEYS.remove(migrationId);
                } else if (Files.exists(staging)) {
                    if (!ACTIVE_REKEYS.contains(migrationId)) {
                        deleteTree(staging);
                    }
                }
            }
        }
    }

    private List<String> listNames(Path directory) throws IOException {
        try (var files = Files.list(directory)) {
            return files.map(Path::getFileName).map(Path::toString).sorted().collect(Collectors.toList());
        }
    }

    private long directorySize(Path directory) throws IOException {
        long total = 0;
        try (var files = Files.list(directory)) {
            for (Path file : files.toList()) {
                if (!Files.isRegularFile(file)) {
                    throw new IOException("Unexpected directory in re-encrypted vault");
                }
                try {
                    total = Math.addExact(total, Files.size(file));
                } catch (ArithmeticException exception) {
                    throw new IOException("Vault storage usage exceeds the supported size range", exception);
                }
            }
        }
        return total;
    }

    private Path migrationPath(String migrationId, String suffix) {
        return path.resolveSibling(".javatvault-rekey-" + path.getFileName() + "-"
                + migrationId + "-" + suffix);
    }

    private void restoreBackup(Path backup, Path staging, Throwable failure) throws IOException {
        try {
            if (Files.exists(path)) {
                deleteTree(path);
            }
            moveDirectory(backup, path);
            if (staging != null) {
                deleteTreeIfExists(staging);
            }
        } catch (IOException rollbackFailure) {
            if (failure != null) {
                failure.addSuppressed(rollbackFailure);
            }
            throw new IOException("Vault rollback failed; backup retained at " + backup, rollbackFailure);
        }
    }

    private static void validateMigrationId(String migrationId) {
        if (!isMigrationId(migrationId)) {
            throw new IllegalArgumentException("Invalid vault migration identifier");
        }
    }

    private static boolean isMigrationId(String migrationId) {
        try {
            return migrationId != null && UUID.fromString(migrationId).toString().equals(migrationId);
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    private static void deleteTreeIfExists(Path directory) throws IOException {
        if (Files.exists(directory)) {
            deleteTree(directory);
        }
    }

    private static void moveDirectory(Path source, Path destination) throws IOException {
        try {
            Files.move(source, destination, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException exception) {
            Files.move(source, destination);
        }
    }

    private static void deleteTree(Path directory) throws IOException {
        if (!Files.exists(directory)) {
            return;
        }
        try (var paths = Files.walk(directory)) {
            List<Path> ordered = new ArrayList<>(paths.sorted(Comparator.reverseOrder()).toList());
            for (Path item : ordered) {
                Files.deleteIfExists(item);
            }
        }
    }

    public void addFile(String filename, byte[] content) throws IOException {
        synchronized (quotaLock) {
            long quota = AppConfig.maxVaultStorageBytes();
            if (content.length > quota - Math.min(quota, getStorageUsageBytes())) {
                throw new StorageQuotaExceededException(quota);
            }
            Path filepath = this.getFilePath(filename);
            Files.createFile(filepath);
            Files.write(filepath, content);
        }
    }
}
