import javax.net.ssl.*;
import java.io.*;
import java.security.KeyStore;

public class SSLServer {
    static final int PORT = 8443;
    static final String KEYSTORE_PATH = "runtime/keys/server.p12";
    static final String KEYSTORE_PASSWORD = "changeit";
    static final String DB_FILE_PATH = "runtime/users.db";
    static final String VAULTS_DIR = "runtime/vaults";
    static final String KEYSTORE_TYPE = "PKCS12";
    static final String TLS_PROTOCOL = "TLSv1.3";

    public static void main(String[] args) throws Exception {
        // Only for testing purposes. A demo account is created for initial testing.
        // TODO: Remove this block in the production version
        Authenticator authenticator = new Authenticator();
        authenticator.createUserIfMissing("testuser", "changeit");

        // Load the server keystore
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE_TYPE);
        try (FileInputStream fis = new FileInputStream(KEYSTORE_PATH)) {
            keyStore.load(fis, KEYSTORE_PASSWORD.toCharArray());
        }

        // Initialize KeyManagerFactory with the keystore
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());

        // Initialize SSLContext
        SSLContext sslContext = SSLContext.getInstance(TLS_PROTOCOL);
        sslContext.init(kmf.getKeyManagers(), null, null);

        // Create SSLServerSocket
        SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
        try (SSLServerSocket serverSocket = (SSLServerSocket) ssf.createServerSocket(PORT)) {
            System.out.println("SSL Server listening on port " + PORT);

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