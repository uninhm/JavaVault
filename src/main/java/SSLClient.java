import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;

import java.nio.file.Files;
import java.nio.file.Path;

import java.security.KeyStore;
import java.security.GeneralSecurityException;

import java.util.List;
import java.util.function.IntConsumer;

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

        Path encrypted = FileEncryption.encrypt(file.toPath(), fileEncryptionKey,
                value -> progress.accept(value / 2));
        try {
            long encryptedSize = Files.size(encrypted);
            if (encryptedSize - FileEncryption.ENVELOPE_OVERHEAD_BYTES > AppConfig.maxFileSizeBytes()) {
                return ErrorCode.FILE_TOO_LARGE;
            }
            if (file.getName().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 255) {
                throw new java.io.IOException("File exceeds transfer format limits");
            }
            out.writeInt(OperationCode.SEND_FILE.getCode());
            out.flush();
            progress.accept(50);
            new FileSender(out).send(encrypted.toFile(), file.getName(),
                    value -> progress.accept(50 + value / 2));
        } finally {
            Files.deleteIfExists(encrypted);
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
                String receivedFileName = new FileReceiver(in).receive(transferDirectory);
                if (!receivedFileName.equals(fileName)) {
                    throw new java.io.IOException("Server returned a different file name");
                }
                FileEncryption.decrypt(transferDirectory.resolve(receivedFileName), destination,
                        receivedFileName, fileEncryptionKey);
            } finally {
                try (java.util.stream.Stream<Path> files = Files.list(transferDirectory)) {
                    for (Path transferredFile : files.toList()) {
                        Files.deleteIfExists(transferredFile);
                    }
                }
                Files.deleteIfExists(transferDirectory);
            }
        }
        return reply;
    }

    /**
     * Changes the account password while preserving the existing vault file key.
     *
     * @param currentPassword current account password
     * @param newPassword replacement password
     * @return password-change result
     * @throws java.io.IOException if the protocol or key wrapping operation fails
     */
    public ErrorCode changePassword(String currentPassword, String newPassword) throws java.io.IOException {
        if (fileEncryptionKey == null || authenticatedUsername == null) {
            return ErrorCode.NOT_AUTHENTICATED;
        }

        byte[] wrappedKey = null;
        try {
            SecretKey wrappingKey = FileEncryption.deriveKey(authenticatedUsername, newPassword);
            wrappedKey = FileEncryption.wrapFileKey(fileEncryptionKey, wrappingKey);

            out.writeInt(OperationCode.CHANGE_PASSWORD.getCode());
            out.writeUTF(currentPassword);
            out.writeUTF(newPassword);
            out.writeInt(wrappedKey.length);
            out.write(wrappedKey);
            out.flush();
            return ErrorCode.fromCode(in.readInt());
        } catch (GeneralSecurityException exception) {
            throw new java.io.IOException("Could not protect the vault key with the new password", exception);
        } finally {
            if (wrappedKey != null) {
                java.util.Arrays.fill(wrappedKey, (byte) 0);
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
        out.writeInt(OperationCode.CREATE_USER.getCode());
        out.writeUTF(username);
        out.writeUTF(password);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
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