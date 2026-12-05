import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.util.List;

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
     * Creates an SSLClient using the provided input and output streams.
     * This constructor is primarily intended for testing purposes,
     * allowing the use of mock streams instead of a real socket connection.
     * @param in
     * @param out
     */
    SSLClient(DataInputStream in, DataOutputStream out) {
        this.socket = null;
        this.in = in;
        this.out = out;
    }

    public ErrorCode authenticate(String username, String password) throws java.io.IOException {
        out.writeInt(OperationCode.AUTHENTICATE.getCode());
        out.writeUTF(username);
        out.writeUTF(password);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    public ErrorCode sendFile(String filePath) throws java.io.IOException {
        java.io.File file = new java.io.File(filePath);
        if (!file.isFile()) {
            return ErrorCode.FILE_NOT_FOUND;
        }

        out.writeInt(OperationCode.SEND_FILE.getCode());
        out.flush();
        new FileSender(out).send(file);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

    public ErrorCode getFile(String fileName, String destinationPath) throws java.io.IOException {
        out.writeInt(OperationCode.GET_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();

        ErrorCode reply = ErrorCode.fromCode(in.readInt());
        if (reply == ErrorCode.SUCCESS) {
            java.nio.file.Files.createDirectories(java.nio.file.Path.of(destinationPath));
            new FileReceiver(in).receive(java.nio.file.Path.of(destinationPath));
        }
        return reply;
    }

    public ErrorCode deleteFile(String fileName) throws java.io.IOException {
        out.writeInt(OperationCode.DELETE_FILE.getCode());
        out.writeUTF(fileName);
        out.flush();
        return ErrorCode.fromCode(in.readInt());
    }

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

    @Override
    public void close() throws java.io.IOException {
        in.close();
        out.close();
        if (socket != null) {
            socket.close();
        }
    }
}