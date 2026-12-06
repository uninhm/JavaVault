import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;

import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

import java.security.KeyStore;
import java.security.GeneralSecurityException;

import java.util.List;
import java.util.function.IntConsumer;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import java.nio.file.attribute.PosixFilePermissions;

import javax.crypto.SecretKey;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

public class SSLClient implements AutoCloseable {
    static final String TRUSTSTORE_TYPE = "PKCS12";
    static final String TLS_PROTOCOL = "TLSv1.3";

    private final SSLSocket socket;
    private final DataOutputStream out;
    private final DataInputStream in;
    private SecretKey fileEncryptionKey;
    private String authenticatedUsername;

    /**
     * Opens a TLS connection to the configured JavaVault server.
     *
     * @throws Exception if the trust store, TLS setup, or network connection fails
     */
    public SSLClient() throws Exception {
        KeyStore trustStore = KeyStore.getInstance(TRUSTSTORE_TYPE);
        try (FileInputStream fis = new FileInputStream(AppConfig.truststorePath())) {
            trustStore.load(fis, AppConfig.truststorePassword().toCharArray());
        }

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL);
        sslContext.init(null, tmf.getTrustManagers(), null);

        SSLSocketFactory sf = sslContext.getSocketFactory();
        socket = (SSLSocket) sf.createSocket(AppConfig.host(), AppConfig.port());

        SSLParameters sslParams = socket.getSSLParameters();
        sslParams.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(sslParams);

        out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
    }

    /**
     * Creates a client using supplied streams instead of opening a TLS socket.
     *
     * @param in server response stream
     * @param out request stream to the server
     */
    SSLClient(DataInputStream in, DataOutputStream out) {
        this.socket = null;
        this.in = in;
        this.out = out;
    }

    /**
     * Authenticates with the server and derives the local file-encryption key.
     *
     * @param username account name
     * @param password account password
     * @return authentication result
     * @throws java.io.IOException if the request, response, or key derivation fails
     */
    public ErrorCode authenticate(String username, String password) throws java.io.IOException {
        out.writeInt(OperationCode.AUTHENTICATE.getCode());
        out.writeUTF(username);
        out.writeUTF(password);
        out.flush();
        ErrorCode result = ErrorCode.fromCode(in.readInt());
        fileEncryptionKey = null;
        authenticatedUsername = null;
        if (result == ErrorCode.SUCCESS) {
            byte[] wrappedKey = null;
            try {
                SecretKey passwordKey = FileEncryption.deriveKey(username, password);
                wrappedKey = getWrappedFileKey();
                fileEncryptionKey = wrappedKey == null
                        ? passwordKey
                        : FileEncryption.unwrapFileKey(wrappedKey, passwordKey);
                authenticatedUsername = username;
            } catch (GeneralSecurityException exception) {
                throw new java.io.IOException("Could not derive the file encryption key", exception);
            } finally {
                if (wrappedKey != null) {
                    java.util.Arrays.fill(wrappedKey, (byte) 0);
                }
            }
        }
        return result;
    }

    private byte[] getWrappedFileKey() throws java.io.IOException {
        out.writeInt(OperationCode.GET_WRAPPED_FILE_KEY.getCode());
        out.flush();
        ErrorCode response = ErrorCode.fromCode(in.readInt());
        if (response != ErrorCode.SUCCESS) {
            throw new java.io.IOException("Could not retrieve the encrypted file key: " + response);
        }

        int length = in.readInt();
        if (length == -1) {
            return null;
        }
        if (length != FileEncryption.WRAPPED_KEY_BYTES) {
            throw new java.io.IOException("Server returned an invalid encrypted file key");
        }
        byte[] wrappedKey = new byte[length];
        in.readFully(wrappedKey);
        return wrappedKey;
    }

    /**
     * Encrypts and uploads a local file using the authenticated account key.
     *
     * @param filePath path to the local plaintext file
     * @return upload result
     * @throws java.io.IOException if encryption or network transfer fails
     */
    public ErrorCode sendFile(String filePath) throws java.io.IOException {
        return sendFile(filePath, progress -> { });
    }

    /**
     * Encrypts and uploads a file while reporting overall operation progress.
     *
     * @param filePath path to the local plaintext file
     * @param progress callback receiving values from 0 to 100
     * @return upload result
     * @throws java.io.IOException if encryption or network transfer fails
     */
    public ErrorCode sendFile(String filePath, IntConsumer progress) throws java.io.IOException {
        if (fileEncryptionKey == null) {
            return ErrorCode.NOT_AUTHENTICATED;
        }
        java.io.File file = new java.io.File(filePath);
        if (!file.isFile()) {
            return ErrorCode.FILE_NOT_FOUND;
        }
        if (Files.size(file.toPath()) > AppConfig.maxFileSizeBytes()) {
            return ErrorCode.FILE_TOO_LARGE;
        }

        javax.crypto.SecretKey fileKey = FileEncryption.generateFileKey();
        byte[] wrappedFileKey = null;
        Path encrypted = null;
        try {
            encrypted = FileEncryption.encrypt(file.toPath(), fileKey,
                    value -> progress.accept(value / 2));
            wrappedFileKey = FileEncryption.wrapFileKey(fileKey, fileEncryptionKey);
            long encryptedSize = Files.size(encrypted);
            if (encryptedSize - FileEncryption.ENVELOPE_OVERHEAD_BYTES > AppConfig.maxFileSizeBytes()) {
                return ErrorCode.FILE_TOO_LARGE;
            }
            if (file.getName().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 255) {
                throw new java.io.IOException("File exceeds transfer format limits");
            }
            out.writeInt(OperationCode.SEND_FILE.getCode());
            out.writeInt(wrappedFileKey.length);
            out.write(wrappedFileKey);
            out.flush();
            progress.accept(50);
            new FileSender(out).send(encrypted.toFile(), file.getName(),
                    value -> progress.accept(50 + value / 2));
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not protect the file encryption key", exception);
        } finally {
            if (encrypted != null) {
                Files.deleteIfExists(encrypted);
            }
            if (wrappedFileKey != null) {
                java.util.Arrays.fill(wrappedFileKey, (byte) 0);
            }
            java.util.Arrays.fill(fileKey.getEncoded(), (byte) 0);
        }
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    /**
     * Downloads a vault file, verifies its integrity, and decrypts it locally.
     *
     * @param fileName vault filename
     * @param destinationPath directory where the plaintext file will be written
     * @return download result
     * @throws java.io.IOException if transfer or authenticated decryption fails
     */
    public ErrorCode getFile(String fileName, String destinationPath) throws java.io.IOException {
        if (fileEncryptionKey == null) {
            return ErrorCode.NOT_AUTHENTICATED;
        }
        out.writeInt(OperationCode.GET_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();

        ErrorCode reply = ErrorCode.fromCode(in.readInt());
        if (reply == ErrorCode.SUCCESS) {
            Path destination = Path.of(destinationPath);
            Files.createDirectories(destination);
            Path transferDirectory = Files.createTempDirectory(destination,
                    ".javatvault-transfer-");
            try {
                ReceivedEncryptedFile received = receiveEncryptedFile(fileName, transferDirectory);
                FileEncryption.decrypt(received.path(), destination,
                        fileName, received.fileKey());
            } finally {
                deleteDirectoryContents(transferDirectory);
            }
        }
        return reply;
    }

    /**
     * Exports the account name and byte-for-byte copies of encrypted vault files.
     *
     * @param archivePath destination ZIP file
     * @throws java.io.IOException if the account is not authenticated or export fails
     */
    public void exportData(Path archivePath) throws java.io.IOException {
        if (fileEncryptionKey == null || authenticatedUsername == null) {
            throw new java.io.IOException("Not authenticated");
        }

        Path transferDirectory = null;
        try {
            Result<List<String>> files = listFiles();
            if (files.errorCode() != ErrorCode.SUCCESS) {
                throw new java.io.IOException("Could not list vault files: " + files.errorCode());
            }
            transferDirectory = createPrivateTempDirectory("javatvault-export-files-");
            for (String fileName : files.data()) {
                if (!isSafeExportFileName(fileName)) {
                    throw new java.io.IOException("Vault contains an unsupported file name");
                }
                ErrorCode response = requestFile(fileName);
                if (response != ErrorCode.SUCCESS) {
                    throw new java.io.IOException(
                            "Could not export vault file '" + fileName + "': " + response);
                }
                receiveEncryptedFile(fileName, transferDirectory);
            }
            writeExportArchive(archivePath, authenticatedUsername, files.data(), transferDirectory);
        } finally {
            if (transferDirectory != null) {
                deleteDirectoryContents(transferDirectory);
            }
        }
    }

    /** Requests one of the account's two configured password-recovery questions. */
    public Result<Integer> getPasswordResetQuestion(String username) throws java.io.IOException {
        out.writeInt(OperationCode.GET_PASSWORD_RESET_QUESTION.getCode());
        out.writeUTF(username);
        out.flush();
        ErrorCode result = ErrorCode.fromCode(in.readInt());
        return result == ErrorCode.SUCCESS
                ? new Result<>(result, in.readInt())
                : new Result<>(result);
    }

    /**
     * Resets a password, saves a local encrypted-data export, and only then clears the server Vault.
     */
    public ErrorCode resetPassword(String username, int questionId, String answer,
            String newPassword, Path archivePath) throws java.io.IOException {
        out.writeInt(OperationCode.RESET_PASSWORD.getCode());
        out.writeUTF(username);
        out.writeInt(questionId);
        out.writeUTF(answer);
        out.writeUTF(newPassword);
        out.flush();

        ErrorCode preliminaryResult = ErrorCode.fromCode(in.readInt());
        if (preliminaryResult != ErrorCode.SUCCESS) {
            return preliminaryResult;
        }

        int fileCount = in.readInt();
        if (fileCount < 0 || fileCount > 100_000) {
            throw new java.io.IOException("Server returned an invalid Vault file count");
        }
        Path transferDirectory = createPrivateTempDirectory("javatvault-reset-files-");
        try {
            java.util.ArrayList<String> fileNames = new java.util.ArrayList<>(fileCount);
            java.util.HashSet<String> uniqueNames = new java.util.HashSet<>();
            for (int i = 0; i < fileCount; i++) {
                String fileName = new FileReceiver(in).receive(transferDirectory);
                if (!isSafeExportFileName(fileName) || !uniqueNames.add(fileName)) {
                    throw new java.io.IOException("Server returned an unsupported Vault file name");
                }
                fileNames.add(fileName);
            }
            try {
                writeExportArchive(archivePath, username, fileNames, transferDirectory);
            } catch (java.io.IOException | RuntimeException exception) {
                try {
                    out.writeBoolean(false);
                    out.flush();
                    in.readInt();
                } catch (java.io.IOException acknowledgementFailure) {
                    exception.addSuppressed(acknowledgementFailure);
                }
                throw exception;
            }
            out.writeBoolean(true);
            out.flush();
            return ErrorCode.fromCode(in.readInt());
        } finally {
            deleteDirectoryContents(transferDirectory);
        }
    }

    private static void writeExportArchive(Path archivePath, String username, List<String> fileNames,
            Path sourceDirectory) throws java.io.IOException {
        Path destination = archivePath.toAbsolutePath().normalize();
        Path parent = destination.getParent();
        Files.createDirectories(parent);
        Path temporaryArchive = Files.createTempFile(parent, ".javatvault-export-", ".tmp");
        try {
            try (ZipOutputStream zip = new ZipOutputStream(
                    new BufferedOutputStream(Files.newOutputStream(temporaryArchive)))) {
                writeZipEntry(zip, "username.txt",
                        (username + System.lineSeparator()).getBytes(StandardCharsets.UTF_8));
                writeZipEntry(zip, "DECRYPTION_GUIDE.txt", decryptionGuide().getBytes(StandardCharsets.UTF_8));
                for (String fileName : fileNames) {
                    if (!isSafeExportFileName(fileName)) {
                        throw new java.io.IOException("Vault contains an unsupported file name");
                    }
                    zip.putNextEntry(new ZipEntry("files/" + fileName));
                    Files.copy(sourceDirectory.resolve(fileName), zip);
                    zip.closeEntry();
                }
            }
            try {
                Files.move(temporaryArchive, destination, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException exception) {
                Files.move(temporaryArchive, destination, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporaryArchive);
        }
    }

    private ErrorCode requestFile(String fileName) throws java.io.IOException {
        out.writeInt(OperationCode.GET_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    private ReceivedEncryptedFile receiveEncryptedFile(String expectedFileName, Path destinationDirectory)
            throws java.io.IOException {
        int wrappedKeyLength = in.readInt();
        byte[] wrappedKey = null;
        SecretKey receivedFileKey = fileEncryptionKey;
        if (wrappedKeyLength != -1) {
            if (wrappedKeyLength != FileEncryption.WRAPPED_KEY_BYTES) {
                throw new java.io.IOException("Server returned an invalid wrapped file key");
            }
            wrappedKey = new byte[wrappedKeyLength];
            in.readFully(wrappedKey);
            try {
                receivedFileKey = FileEncryption.unwrapFileKey(wrappedKey, fileEncryptionKey);
            } catch (GeneralSecurityException exception) {
                throw new java.io.IOException("Could not unwrap the file encryption key", exception);
            } finally {
                java.util.Arrays.fill(wrappedKey, (byte) 0);
            }
        }
        String receivedFileName = new FileReceiver(in).receive(destinationDirectory);
        if (!receivedFileName.equals(expectedFileName)) {
            throw new java.io.IOException("Server returned a different file name");
        }
        return new ReceivedEncryptedFile(
                destinationDirectory.resolve(receivedFileName), receivedFileKey);
    }

    private static void writeZipEntry(ZipOutputStream zip, String name, byte[] contents)
            throws java.io.IOException {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(contents);
        zip.closeEntry();
    }

    private static boolean isSafeExportFileName(String fileName) {
        return fileName != null && !fileName.isBlank()
                && !fileName.equals(".") && !fileName.equals("..")
                && fileName.indexOf('/') < 0 && fileName.indexOf('\\') < 0 && fileName.indexOf(':') < 0
                && fileName.chars().noneMatch(Character::isISOControl);
    }

    private static void deleteDirectoryContents(Path directory) throws java.io.IOException {
        try (java.util.stream.Stream<Path> files = Files.list(directory)) {
            for (Path file : files.toList()) {
                Files.deleteIfExists(file);
            }
        }
        Files.deleteIfExists(directory);
    }

    private static Path createPrivateTempDirectory(String prefix) throws java.io.IOException {
        try {
            return Files.createTempDirectory(prefix,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } catch (UnsupportedOperationException exception) {
            return Files.createTempDirectory(prefix);
        }
    }

    private static String decryptionGuide() {
        return """
                JavaVault encrypted data export
                ================================

                This archive contains:
                - username.txt: the account name used to derive the password key.
                - files/: byte-for-byte copies of the encrypted files currently stored in the Vault.
                - this guide.

                Files are copied exactly as they are stored in the Vault. The export does
                not decrypt or re-encrypt them.

                Password-derived key
                --------------------
                Use the password that was in effect when the current Vault encryption key
                was created, and the exact username in username.txt. After a password change,
                use the new password.
                If this archive was created during a password reset, its files remain
                encrypted with the password that was in effect before the reset. The new
                password does not decrypt them. If that previous password is unknown, the
                encrypted files cannot be decrypted; no key is included in this archive.
                Compute:
                1. salt = the first 16 bytes of SHA-256(UTF-8("JavaVault file key v1:") ||
                   UTF-8(username)).
                2. PBKDF2WithHmacSHA256(password, salt, 600000 iterations, 192 bits).
                   The result is a 24-byte AES key.
                No key, key wrapper, password, or other credential is stored in this archive.

                Decrypting a file
                -----------------
                Each file starts with 8 ASCII bytes "JVAES192", followed by a 12-byte nonce
                and AES-GCM ciphertext including its 16-byte authentication tag. Decrypt the
                bytes after the first 20 bytes using AES/GCM/NoPadding, the derived key, the
                nonce, and a 128-bit tag. No AAD is used. Always verify the GCM tag before
                using the plaintext.

                Java key-derivation example
                --------------------------
                SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 600000, 192);
                byte[] keyBytes = factory.generateSecret(spec).getEncoded();
                SecretKey passwordKey = new SecretKeySpec(keyBytes, "AES");
                spec.clearPassword();

                For files too large to fit in memory, decrypt with Cipher.update() in chunks,
                then call Cipher.doFinal() and do not accept output unless authentication succeeds.
                """;
    }

    /**
     * Changes the account password after re-encrypting every vault file with the new key.
     *
     * @param currentPassword current account password
     * @param newPassword replacement password
     * @return password-change result
     * @throws java.io.IOException if vault migration or protocol communication fails
     */
    public ErrorCode changePassword(String currentPassword, String newPassword) throws java.io.IOException {
        if (fileEncryptionKey == null || authenticatedUsername == null) {
            return ErrorCode.NOT_AUTHENTICATED;
        }

        try {
            PasswordPolicy.validate(newPassword);
        } catch (IllegalArgumentException exception) {
            return ErrorCode.WEAK_PASSWORD;
        }

        Path transferDirectory = null;
        Path plaintextDirectory = null;
        Path encryptedDirectory = null;
        java.util.Map<String, byte[]> rewrappedFileKeys = new java.util.HashMap<>();
        boolean requestStarted = false;
        try {
            SecretKey newFileKey = FileEncryption.deriveKey(authenticatedUsername, newPassword);
            Result<List<String>> files = listFiles();
            if (files.errorCode() != ErrorCode.SUCCESS) {
                return files.errorCode();
            }
            if (files.data().size() > 100_000) {
                throw new java.io.IOException("Vault contains too many files to re-encrypt safely");
            }

            transferDirectory = createPrivateTempDirectory("javatvault-rekey-download-");
            plaintextDirectory = createPrivateTempDirectory("javatvault-rekey-plaintext-");
            encryptedDirectory = createPrivateTempDirectory("javatvault-rekey-encrypted-");
            for (String fileName : files.data()) {
                if (!isSafeExportFileName(fileName)) {
                    throw new java.io.IOException("Vault contains an unsupported file name");
                }
                ErrorCode response = requestFile(fileName);
                if (response != ErrorCode.SUCCESS) {
                    throw new java.io.IOException(
                            "Could not prepare vault file '" + fileName + "': " + response);
                }
                ReceivedEncryptedFile received = receiveEncryptedFile(fileName, transferDirectory);
                Path oldCiphertext = received.path();
                if (!FileEncryption.hasEncryptionHeader(oldCiphertext)) {
                    throw new java.io.IOException(
                            "Cannot change password while unencrypted legacy file '" + fileName + "' exists");
                }

                Path plaintext = plaintextDirectory.resolve(fileName);
                Path newCiphertext = null;
                SecretKey newFileKeyForFile = null;
                byte[] rewrappedFileKey = null;
                try {
                    FileEncryption.decrypt(oldCiphertext, plaintextDirectory, fileName,
                            received.fileKey());
                    newFileKeyForFile = FileEncryption.generateFileKey();
                    newCiphertext = FileEncryption.encrypt(plaintext, newFileKeyForFile);
                    rewrappedFileKey = FileEncryption.wrapFileKey(newFileKeyForFile, newFileKey);
                    rewrappedFileKeys.put(fileName, rewrappedFileKey);
                    Files.copy(newCiphertext, encryptedDirectory.resolve(fileName));
                } finally {
                    Files.deleteIfExists(oldCiphertext);
                    Files.deleteIfExists(plaintext);
                    if (newCiphertext != null) {
                        Files.deleteIfExists(newCiphertext);
                    }
                    if (newFileKeyForFile != null) {
                        java.util.Arrays.fill(newFileKeyForFile.getEncoded(), (byte) 0);
                    }
                }
            }

            requestStarted = true;
            out.writeInt(OperationCode.CHANGE_PASSWORD.getCode());
            out.writeUTF(currentPassword);
            out.writeUTF(newPassword);
            out.flush();
            ErrorCode prepared = ErrorCode.fromCode(in.readInt());
            if (prepared != ErrorCode.SUCCESS) {
                return prepared;
            }

            out.writeInt(files.data().size());
            for (String fileName : files.data()) {
                byte[] rewrappedFileKey = rewrappedFileKeys.get(fileName);
                out.writeInt(rewrappedFileKey.length);
                out.write(rewrappedFileKey);
                new FileSender(out).send(encryptedDirectory.resolve(fileName).toFile(), fileName);
            }
            out.flush();
            ErrorCode result = ErrorCode.fromCode(in.readInt());
            if (result == ErrorCode.SUCCESS) {
                fileEncryptionKey = newFileKey;
            }
            return result;
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not re-encrypt vault files with the new password", exception);
        } catch (java.io.IOException exception) {
            if (requestStarted) {
                try {
                    close();
                } catch (java.io.IOException closeFailure) {
                    exception.addSuppressed(closeFailure);
                }
            }
            throw exception;
        } finally {
            for (byte[] wrappedKey : rewrappedFileKeys.values()) {
                java.util.Arrays.fill(wrappedKey, (byte) 0);
            }
            try {
                if (transferDirectory != null) {
                    deleteDirectoryContents(transferDirectory);
                }
            } finally {
                try {
                    if (plaintextDirectory != null) {
                        deleteDirectoryContents(plaintextDirectory);
                    }
                } finally {
                    if (encryptedDirectory != null) {
                        deleteDirectoryContents(encryptedDirectory);
                    }
                }
            }
        }
    }

    /** Deletes a file from the authenticated user's vault. */
    public ErrorCode deleteFile(String fileName) throws java.io.IOException {
        out.writeInt(OperationCode.DELETE_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    /** Lists filenames in the authenticated user's vault. */
    public Result<List<String>> listFiles() throws java.io.IOException {
        out.writeInt(OperationCode.LIST_FILES.getCode());
        out.flush();

        ErrorCode reply = ErrorCode.fromCode(in.readInt());
        if (reply != ErrorCode.SUCCESS) {
            return new Result<>(reply);
        }

        int count = in.readInt();
        java.util.List<String> files = new java.util.ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            files.add(in.readUTF());
        }
        return new Result<>(reply, files);
    }

    /** Retrieves the authenticated account's used storage and quota. */
    public Result<StorageUsage> getStorageUsage() throws java.io.IOException {
        out.writeInt(OperationCode.GET_STORAGE_USAGE.getCode());
        out.flush();

        ErrorCode reply = ErrorCode.fromCode(in.readInt());
        if (reply != ErrorCode.SUCCESS) {
            return new Result<>(reply);
        }
        return new Result<>(reply, new StorageUsage(in.readLong(), in.readLong()));
    }

    /**
     * Creates a new JavaVault account.
     *
     * @param username account name
     * @param password plaintext password
     * @return server result code
     * @throws java.io.IOException if network communication fails
     */
    public ErrorCode createUser(String username, String password) throws java.io.IOException {
        return createUser(username, password, -1, "", -1, "");
    }

    /**
     * Creates an account with two distinct security questions and their answers.
     */
    public ErrorCode createUser(String username, String password, int firstQuestion, String firstAnswer,
            int secondQuestion, String secondAnswer) throws java.io.IOException {
        out.writeInt(OperationCode.CREATE_USER.getCode());
        out.writeUTF(username);
        out.writeUTF(password);
        out.writeInt(firstQuestion);
        out.writeUTF(firstAnswer);
        out.writeInt(secondQuestion);
        out.writeUTF(secondAnswer);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    private record ReceivedEncryptedFile(Path path, SecretKey fileKey) {
    }

    /** Closes the connection streams and the underlying TLS socket, if present. */
    @Override
    public void close() throws java.io.IOException {
        fileEncryptionKey = null;
        authenticatedUsername = null;
        if (socket != null) {
            socket.close();
        } else {
            in.close();
            out.close();
        }
    }
}