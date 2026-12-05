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

public class SSLClient {
    static final String TRUSTSTORE_TYPE = "PKCS12";
    static final String TLS_PROTOCOL = "TLSv1.3";

    public static void main(String[] args) throws Exception {
        String truststorePath = AppConfig.truststorePath();
        String truststorePassword = AppConfig.truststorePassword();

        // Load the client truststore
        KeyStore trustStore = KeyStore.getInstance(TRUSTSTORE_TYPE);
        try (FileInputStream fis = new FileInputStream(truststorePath)) {
            trustStore.load(fis, truststorePassword.toCharArray());
        }

        // Initialize TrustManagerFactory
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        // Initialize SSLContext
        SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL);
        sslContext.init(null, tmf.getTrustManagers(), null);

        // Create SSLSocket and connect
        SSLSocketFactory sf = sslContext.getSocketFactory();
        try (SSLSocket socket = (SSLSocket) sf.createSocket(AppConfig.host(), AppConfig.port())) {

            SSLParameters sslParams = socket.getSSLParameters();

            // Enable hostname verification
            sslParams.setEndpointIdentificationAlgorithm("HTTPS");

            socket.setSSLParameters(sslParams);

            try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()))) {

                // Authenticate using the configured client credentials
                out.writeInt(OperationCode.AUTHENTICATE.getCode()); // Operation code for authentication
                out.writeUTF("testuser");
                out.writeUTF("changeit");
                out.flush();

                // Read server reply for authentication
                ErrorCode replyError = ErrorCode.fromCode(in.readInt());
                System.out.println("Server replied: " + replyError);
            }
        }
    }

    public ErrorCode authenticate(String username, String password) {
        throw new UnsupportedOperationException("Not implemented yet");
    }

    public ErrorCode sendFile(String filePath) {
        throw new UnsupportedOperationException("Not implemented yet");
    }

    public ErrorCode getFile(String fileName, String destinationPath) {
        throw new UnsupportedOperationException("Not implemented yet");
    }

    public ErrorCode deleteFile(String fileName) {
        throw new UnsupportedOperationException("Not implemented yet");
    }

    public Result<List<String>> listFiles() {
        throw new UnsupportedOperationException("Not implemented yet");
    }
}