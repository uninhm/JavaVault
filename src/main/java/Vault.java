import java.io.IOException;
import java.io.DataInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.stream.Collectors;

/**
 * Given a path, this class administrates the possible operations
 * on the files contained on that folder, corresponding to a user's files.
 */
class Vault {
    private static final ConcurrentMap<Path, Object> QUOTA_LOCKS = new ConcurrentHashMap<>();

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
        return this.path.resolve(filename);
    }

    public byte[] getFileContent(String filename) throws IOException {
        return Files.readAllBytes(this.getFilePath(filename));
    }

    public void delete(String filename) throws IOException {
        synchronized (quotaLock) {
            Files.delete(this.getFilePath(filename));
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
        try (var files = Files.list(this.path)) {
            return files
                    .map(Path::getFileName)
                    .map(Path::toString)
                    .sorted()
                    .collect(Collectors.toList());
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
