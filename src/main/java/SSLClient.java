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

import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Client API for authenticating with a JavaVault server and managing encrypted vault files.
 *
 * <p>File encryption keys are wrapped and unwrapped on the client; the server receives
 * encrypted files and wrapped key envelopes only.</p>
 */
public class SSLClient implements AutoCloseable {
    static final String TRUSTSTORE_TYPE = "PKCS12";
    static final String TLS_PROTOCOL = "TLSv1.3";

    private final SSLSocket socket;
    private final DataOutputStream out;
    private final DataInputStream in;
    private SecretKey fileEncryptionKey;
    private PrivateKey userPrivateKey;
    private PublicKey userPublicKey;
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
        userPrivateKey = null;
        userPublicKey = null;
        authenticatedUsername = null;
        if (result == ErrorCode.SUCCESS) {
            try {
                byte[] publicKeyBytes = getPublicKey();
                if (publicKeyBytes == null) {
                    KeyPair keyPair = FileEncryption.generateUserKeyPair();
                    userPrivateKey = keyPair.getPrivate();
                    userPublicKey = keyPair.getPublic();
                    savePrivateKey(username, password, userPrivateKey);
                    savePublicKey(username, userPublicKey);
                } else {
                    userPublicKey = KeyFactory.getInstance("RSA").generatePublic(
                            new X509EncodedKeySpec(publicKeyBytes));
                    try {
                        userPrivateKey = loadPrivateKey(username, password);
                    } catch (java.io.IOException exception) {
                        throw exception;
                    }
                }
                authenticatedUsername = username;
            } catch (GeneralSecurityException exception) {
                throw new java.io.IOException("Could not load the user's public/private key pair",
                        exception);
            }
        }
        return result;
    }

    /**
     * Retrieves the authenticated user's registered DER-encoded RSA public key.
     *
     * @return the encoded public key, or {@code null} if the user has not registered one
     * @throws java.io.IOException if the request fails or the server returns an invalid response
     */
    private byte[] getPublicKey() throws java.io.IOException {
        out.writeInt(OperationCode.GET_PUBLIC_KEY.getCode());
        out.flush();
        ErrorCode response = ErrorCode.fromCode(in.readInt());
        if (response != ErrorCode.SUCCESS) {
            throw new java.io.IOException("Could not retrieve the user's public key: " + response);
        }
        int length = in.readInt();
        if (length == -1) {
            return null;
        }
        if (length <= 0 || length > 4096) {
            throw new java.io.IOException("Server returned an invalid public key");
        }
        byte[] publicKey = new byte[length];
        in.readFully(publicKey);
        return publicKey;
    }

    /**
     * Registers the user's DER-encoded RSA public key with the server.
     *
     * @param username account name whose public key is being registered
     * @param publicKey RSA public key to register
     * @throws java.io.IOException if the request fails or the server rejects the key
     */
    private void savePublicKey(String username, PublicKey publicKey) throws java.io.IOException {
        byte[] encoded = publicKey.getEncoded();
        out.writeInt(OperationCode.SAVE_PUBLIC_KEY.getCode());
        out.writeInt(encoded.length);
        out.write(encoded);
        out.flush();
        ErrorCode response = ErrorCode.fromCode(in.readInt());
        if (response != ErrorCode.SUCCESS) {
            throw new java.io.IOException("Could not save the user's public key: " + response);
        }
    }

    /**
     * Derives the local JCEKS store password from the account name.
     *
     * @param username account name used to derive the local store password
     * @return the derived password characters; the caller must clear the returned array
     * @throws java.io.IOException if the username is missing or the digest cannot be computed
     */
    private static char[] privateKeyStorePassword(String username) throws java.io.IOException {
        if (username == null || username.isBlank()) {
            throw new java.io.IOException("Username is required");
        }
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(("JavaVault local key " + username).getBytes(StandardCharsets.UTF_8));
            char[] result = new char[digest.length * 2];
            char[] hex = "0123456789abcdef".toCharArray();
            for (int i = 0; i < digest.length; i++) {
                result[i * 2] = hex[(digest[i] >>> 4) & 0xf];
                result[i * 2 + 1] = hex[digest[i] & 0xf];
            }
            java.util.Arrays.fill(digest, (byte) 0);
            return result;
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not derive the local key-store password", exception);
        }
    }

    /**
     * Creates the local key directory if needed and resolves the account's key-store path.
     *
     * @param username account name used in the key-store filename
     * @return path to the account's local key store
     * @throws java.io.IOException if the username is missing or the directory cannot be created
     */
    private static Path privateKeyStorePath(String username) throws java.io.IOException {
        if (username == null || username.isBlank()) {
            throw new java.io.IOException("Username is required");
        }
        Path directory = Path.of(System.getProperty("user.home"), ".javavault", "keys");
        Files.createDirectories(directory);
        return directory.resolve(username + ".jceks");
    }

    /**
     * Stores an RSA private key in the account's local JCEKS key store.
     *
     * @param username account name associated with the key store
     * @param password account password associated with the account; the local store password
     *        is derived from the username
     * @param privateKey RSA private key to persist locally
     * @throws java.io.IOException if the key store cannot be created or written
     */
    private static void savePrivateKey(String username, String password, PrivateKey privateKey)
            throws java.io.IOException {
        Path keyStorePath = privateKeyStorePath(username);
        char[] passwordChars = privateKeyStorePassword(username);
        try {
            KeyStore keyStore = KeyStore.getInstance("JCEKS");
            keyStore.load(null, passwordChars);
            SecretKey storedKey = new SecretKeySpec(privateKey.getEncoded(), "RAW");
            keyStore.setKeyEntry("private-key", storedKey, passwordChars, null);
            try (java.io.OutputStream output = Files.newOutputStream(keyStorePath,
                    java.nio.file.StandardOpenOption.CREATE,
                    java.nio.file.StandardOpenOption.TRUNCATE_EXISTING)) {
                keyStore.store(output, passwordChars);
            }
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not save the user's private key", exception);
        } finally {
            java.util.Arrays.fill(passwordChars, '\0');
        }
    }

    /**
     * Loads and reconstructs the account's RSA private key from its local JCEKS key store.
     *
     * @param username account name associated with the key store
     * @param password account password associated with the account; the local store password
     *        is derived from the username
     * @return the reconstructed RSA private key
     * @throws java.io.IOException if the key store is missing, invalid, or cannot be read
     */
    private static PrivateKey loadPrivateKey(String username, String password)
            throws java.io.IOException {
        Path keyStorePath = privateKeyStorePath(username);
        char[] passwordChars = privateKeyStorePassword(username);
        try (java.io.InputStream input = Files.newInputStream(keyStorePath)) {
            KeyStore keyStore = KeyStore.getInstance("JCEKS");
            keyStore.load(input, passwordChars);
            java.security.Key key = keyStore.getKey("private-key", passwordChars);
            if (!(key instanceof SecretKey storedKey)
                    || !"RAW".equals(storedKey.getFormat())
                    || !"RAW".equals(storedKey.getAlgorithm())) {
                throw new java.io.IOException("User private key is missing or invalid");
            }
            return KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(storedKey.getEncoded()));
        } catch (java.nio.file.NoSuchFileException exception) {
            throw new java.io.IOException(
                    "The account private key is missing on this client", exception);
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not load the user's private key", exception);
        } finally {
            java.util.Arrays.fill(passwordChars, '\0');
        }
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
        if (userPublicKey == null) {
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
            wrappedFileKey = FileEncryption.wrapFileKey(fileKey, userPublicKey);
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
        if (userPrivateKey == null) {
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
     * Shares an encrypted file by unwrapping its file key locally, wrapping it with
     * the recipient's public key, and asking the server to copy the ciphertext into
     * that user's vault. The plaintext file key is never sent to the server.
     *
     * @apiNote The copy is independent of the original, counts against the
     *          recipient's storage quota, and is not removed when the original is deleted.
     * @param fileName name of the file in the authenticated user's vault
     * @param recipientUsername registered account that will receive the copy
     * @return the server result: {@link ErrorCode#SUCCESS} if copied, or an error
     *         such as {@link ErrorCode#NOT_AUTHENTICATED},
     *         {@link ErrorCode#FILE_NOT_FOUND}, {@link ErrorCode#USER_NOT_FOUND},
     *         {@link ErrorCode#PUBLIC_KEY_NOT_FOUND},
     *         {@link ErrorCode#FILE_ALREADY_EXISTS}, or
     *         {@link ErrorCode#STORAGE_QUOTA_EXCEEDED}
     * @throws java.io.IOException if network communication fails or the owner's
     *         wrapped file key or recipient's public key cannot be processed
     */
    public ErrorCode shareFile(String fileName, String recipientUsername) throws java.io.IOException {
        if (userPrivateKey == null || authenticatedUsername == null) {
            return ErrorCode.NOT_AUTHENTICATED;
        }
        if (fileName == null || recipientUsername == null || recipientUsername.isBlank()) {
            return ErrorCode.INVALID_OPERATION;
        }

        out.writeInt(OperationCode.GET_FILE_WRAPPED_KEY.getCode());
        out.writeUTF(fileName);
        out.flush();
        ErrorCode reply = ErrorCode.fromCode(in.readInt());
        if (reply != ErrorCode.SUCCESS) {
            return reply;
        }
        int ownerWrappedKeyLength = in.readInt();
        if (ownerWrappedKeyLength != FileEncryption.RSA_WRAPPED_KEY_BYTES) {
            throw new java.io.IOException("Server returned an invalid wrapped file key");
        }

        byte[] ownerWrappedKey = new byte[ownerWrappedKeyLength];
        byte[] recipientPublicKeyBytes = null;
        byte[] recipientWrappedKey = null;
        try {
            in.readFully(ownerWrappedKey);
            SecretKey fileKey;
            try {
                fileKey = FileEncryption.unwrapFileKey(ownerWrappedKey, userPrivateKey);
            } catch (GeneralSecurityException exception) {
                throw new java.io.IOException("Could not unwrap the file encryption key", exception);
            }

            out.writeInt(OperationCode.GET_USER_PUBLIC_KEY.getCode());
            out.writeUTF(recipientUsername);
            out.flush();
            reply = ErrorCode.fromCode(in.readInt());
            if (reply != ErrorCode.SUCCESS) {
                return reply;
            }
            int publicKeyLength = in.readInt();
            if (publicKeyLength <= 0 || publicKeyLength > 4096) {
                throw new java.io.IOException("Server returned an invalid recipient public key");
            }
            recipientPublicKeyBytes = new byte[publicKeyLength];
            in.readFully(recipientPublicKeyBytes);

            PublicKey recipientPublicKey;
            try {
                recipientPublicKey = KeyFactory.getInstance("RSA").generatePublic(
                        new X509EncodedKeySpec(recipientPublicKeyBytes));
            } catch (GeneralSecurityException exception) {
                throw new java.io.IOException("Could not load the recipient's public key", exception);
            }
            try {
                recipientWrappedKey = FileEncryption.wrapFileKey(fileKey, recipientPublicKey);
            } catch (GeneralSecurityException exception) {
                throw new java.io.IOException("Could not protect the file key for the recipient", exception);
            }

            out.writeInt(OperationCode.SHARE_FILE.getCode());
            out.writeUTF(fileName);
            out.writeUTF(recipientUsername);
            out.writeInt(recipientWrappedKey.length);
            out.write(recipientWrappedKey);
            out.flush();
            return ErrorCode.fromCode(in.readInt());
        } finally {
            java.util.Arrays.fill(ownerWrappedKey, (byte) 0);
            if (recipientPublicKeyBytes != null) {
                java.util.Arrays.fill(recipientPublicKeyBytes, (byte) 0);
            }
            if (recipientWrappedKey != null) {
                java.util.Arrays.fill(recipientWrappedKey, (byte) 0);
            }
        }
    }

    /**
     * Exports the account name and byte-for-byte copies of encrypted vault files.
     *
     * @param archivePath destination ZIP file
     * @throws java.io.IOException if the account is not authenticated or export fails
     */
    public void exportData(Path archivePath) throws java.io.IOException {
        if (userPrivateKey == null || authenticatedUsername == null) {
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

    /**
     * Requests one of the account's configured password-recovery questions.
     *
     * @param username account name whose recovery question is requested
     * @return the result and, on success, the selected question identifier
     * @throws java.io.IOException if the request or response cannot be transferred
     */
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
     * Resets an account password after receiving and saving an encrypted export of its vault.
     * The server clears the vault only after the client confirms that the archive was saved.
     *
     * @param username account name whose password is being reset
     * @param questionId configured recovery-question identifier
     * @param answer answer to the selected recovery question
     * @param newPassword replacement account password
     * @param archivePath destination path for the encrypted vault export
     * @return the password-reset result
     * @throws java.io.IOException if communication or archive creation fails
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

    /**
     * Writes an encrypted-data export ZIP through a temporary file and atomically replaces
     * the requested destination when possible.
     *
     * @param archivePath destination ZIP path
     * @param username account name to include in the archive
     * @param fileNames vault filenames to include
     * @param sourceDirectory directory containing the transferred encrypted files
     * @throws java.io.IOException if an entry cannot be written or the archive cannot be moved
     */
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

    /**
     * Requests one named file from the authenticated user's vault.
     *
     * @param fileName vault filename to request
     * @return the server's response code
     * @throws java.io.IOException if the request or response cannot be transferred
     */
    private ErrorCode requestFile(String fileName) throws java.io.IOException {
        out.writeInt(OperationCode.GET_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    /**
     * Reads a wrapped file key and encrypted file packet, then unwraps the key locally.
     *
     * @param expectedFileName filename expected in the received packet
     * @param destinationDirectory directory where the encrypted packet is stored
     * @return the received ciphertext path and its unwrapped file key
     * @throws java.io.IOException if the envelope, file packet, or returned filename is invalid
     */
    private ReceivedEncryptedFile receiveEncryptedFile(String expectedFileName, Path destinationDirectory)
            throws java.io.IOException {
        int wrappedKeyLength = in.readInt();
        byte[] wrappedKey = null;
        SecretKey receivedFileKey = null;
        if (wrappedKeyLength == -1) {
            throw new java.io.IOException("Server returned no wrapped file key");
        } else {
            if (wrappedKeyLength != FileEncryption.RSA_WRAPPED_KEY_BYTES) {
                throw new java.io.IOException("Server returned an invalid wrapped file key");
            }
            wrappedKey = new byte[wrappedKeyLength];
            in.readFully(wrappedKey);
            try {
                receivedFileKey = FileEncryption.unwrapFileKey(wrappedKey, userPrivateKey);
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

    /**
     * Writes one complete entry to an export ZIP.
     *
     * @param zip destination ZIP stream
     * @param name entry name
     * @param contents entry bytes
     * @throws java.io.IOException if the ZIP entry cannot be written
     */
    private static void writeZipEntry(ZipOutputStream zip, String name, byte[] contents)
            throws java.io.IOException {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(contents);
        zip.closeEntry();
    }

    /**
     * Checks that a filename can safely be used as a single export-archive path component.
     *
     * @param fileName candidate vault filename
     * @return {@code true} if the name is non-empty and contains no path separators or controls
     */
    private static boolean isSafeExportFileName(String fileName) {
        return fileName != null && !fileName.isBlank()
                && !fileName.equals(".") && !fileName.equals("..")
                && fileName.indexOf('/') < 0 && fileName.indexOf('\\') < 0 && fileName.indexOf(':') < 0
                && fileName.chars().noneMatch(Character::isISOControl);
    }

    /**
     * Deletes the files in a temporary directory and then removes the directory itself.
     *
     * @param directory temporary directory to clean
     * @throws java.io.IOException if its contents or the directory cannot be deleted
     */
    private static void deleteDirectoryContents(Path directory) throws java.io.IOException {
        try (java.util.stream.Stream<Path> files = Files.list(directory)) {
            for (Path file : files.toList()) {
                Files.deleteIfExists(file);
            }
        }
        Files.deleteIfExists(directory);
    }

    /**
     * Creates a temporary directory with owner-only permissions where supported.
     *
     * @param prefix prefix used for the generated directory name
     * @return the created temporary directory
     * @throws java.io.IOException if the directory cannot be created
     */
    private static Path createPrivateTempDirectory(String prefix) throws java.io.IOException {
        try {
            return Files.createTempDirectory(prefix,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } catch (UnsupportedOperationException exception) {
            return Files.createTempDirectory(prefix);
        }
    }

    /**
     * Returns the instructions embedded in an encrypted-data export archive.
     *
     * @return plaintext guide describing the archive and file-decryption format
     */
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
     * Changes the account password without re-encrypting files or changing RSA file-key envelopes.
     *
     * @param currentPassword current account password
     * @param newPassword replacement password
     * @return password-change result
     * @throws java.io.IOException if protocol communication fails
     */
    public ErrorCode changePassword(String currentPassword, String newPassword) throws java.io.IOException {
        if (userPrivateKey == null || authenticatedUsername == null) {
            return ErrorCode.NOT_AUTHENTICATED;
        }
        try {
            PasswordPolicy.validate(newPassword);
        } catch (IllegalArgumentException exception) {
            return ErrorCode.WEAK_PASSWORD;
        }
        out.writeInt(OperationCode.CHANGE_PASSWORD.getCode());
        out.writeUTF(currentPassword);
        out.writeUTF(newPassword);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    /**
     * Deletes a file from the authenticated user's vault.
     *
     * @param fileName name of the vault file to delete
     * @return the server's deletion result
     * @throws java.io.IOException if the request or response cannot be transferred
     */
    public ErrorCode deleteFile(String fileName) throws java.io.IOException {
        out.writeInt(OperationCode.DELETE_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    /**
     * Lists filenames in the authenticated user's vault.
     *
     * @return the server result and, on success, the sorted filenames
     * @throws java.io.IOException if the request or response cannot be transferred
     */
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

    /**
     * Retrieves the authenticated account's used storage and configured quota.
     *
     * @return the server result and, on success, the storage usage
     * @throws java.io.IOException if the request or response cannot be transferred
     */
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
     * Attempts to create an account without recovery questions.
     *
     * @apiNote Account creation requires two distinct recovery questions. Use the overload
     *          that accepts both question identifiers and answers.
     *
     * @param username account name
     * @param password plaintext password
     * @return server result code, normally {@link ErrorCode#INVALID_OPERATION} because
     *         this overload does not provide the required recovery questions
     * @throws java.io.IOException if network communication fails
     */
    public ErrorCode createUser(String username, String password) throws java.io.IOException {
        return createUser(username, password, -1, "", -1, "");
    }

    /**
     * Creates an account with two distinct security questions and their answers.
     *
     * @param username account name
     * @param password initial account password
     * @param firstQuestion identifier of the first recovery question
     * @param firstAnswer answer to the first recovery question
     * @param secondQuestion identifier of the second recovery question
     * @param secondAnswer answer to the second recovery question
     * @return the server's account-creation result
     * @throws java.io.IOException if key generation or network communication fails
     */
    public ErrorCode createUser(String username, String password, int firstQuestion, String firstAnswer,
            int secondQuestion, String secondAnswer) throws java.io.IOException {
        KeyPair keyPair;
        try {
            keyPair = FileEncryption.generateUserKeyPair();
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not create the user's key pair", exception);
        }
        out.writeInt(OperationCode.CREATE_USER.getCode());
        out.writeUTF(username);
        out.writeUTF(password);
        out.writeInt(firstQuestion);
        out.writeUTF(firstAnswer);
        out.writeInt(secondQuestion);
        out.writeUTF(secondAnswer);
        byte[] publicKey = keyPair.getPublic().getEncoded();
        out.writeInt(publicKey.length);
        out.write(publicKey);
        out.flush();
        ErrorCode result = ErrorCode.fromCode(in.readInt());
        if (result == ErrorCode.SUCCESS) {
            savePrivateKey(username, password, keyPair.getPrivate());
        }
        return result;
    }

    /**
     * Holds a received ciphertext file and the locally unwrapped key needed to decrypt it.
     *
     * @param path path to the received encrypted file
     * @param fileKey unwrapped AES file key
     */
    private record ReceivedEncryptedFile(Path path, SecretKey fileKey) {
    }

    /**
     * Clears locally held session references and closes the client connection.
     *
     * @throws java.io.IOException if closing a stream or the TLS socket fails
     */
    @Override
    public void close() throws java.io.IOException {
        fileEncryptionKey = null;
        userPrivateKey = null;
        userPublicKey = null;
        authenticatedUsername = null;
        if (socket != null) {
            socket.close();
        } else {
            in.close();
            out.close();
        }
    }
}