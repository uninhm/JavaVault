import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class SSLServer {
    static final String KEYSTORE_TYPE = "PKCS12";
    static final String TLS_PROTOCOL = "TLSv1.3";

    public static void main(String[] args) throws Exception {
        // Configuration
        int port = AppConfig.port();
        String keystorePath = AppConfig.keystorePath();
        String keystorePassword = AppConfig.keystorePassword();

        // Initialize the authenticator to manage user credentials
        Authenticator authenticator = new Authenticator();

        // Only for testing purposes. A demo account is created for initial testing.
        // TODO: Remove this block in the production version
        authenticator.createUserIfMissing("testuser", "changeit");

        // Load the server keystore
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
        try (FileInputStream fis = new FileInputStream(keystorePath)) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        // Initialize KeyManagerFactory with the keystore
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, keystorePassword.toCharArray());

        // Initialize SSLContext
        SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL);
        sslContext.init(kmf.getKeyManagers(), null, null);

        // Create SSLServerSocket
        SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
        try (SSLServerSocket serverSocket = (SSLServerSocket) ssf.createServerSocket(port)) {
            System.out.println("SSL Server listening on port " + port);

            while (true) {
                try {
                    SSLSocket clientSocket = (SSLSocket) serverSocket.accept();
                    ClientHandler handler = new ClientHandler(clientSocket);
                    new Thread(handler).start();
                    System.out.println("Accepted connection from " + clientSocket.getInetAddress());
                } catch (IOException e) {
                    System.err.println("Client connection error: " + e.getMessage());
                }
            }
        }
    }
}