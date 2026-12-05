import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** End-to-end test of authentication and vault operations over a socket.
 * The server creates no demo account; reset this test's own credential fixture. */
class ServerClientInteractionTest {
    private static final String TEST_USERNAME = "javatest_f7C91xQm_4Z2";
    private static final String TEST_PASSWORD = "StrongTestUser!123";
    private static final String NEW_TEST_PASSWORD = "NewStrongTestUser!456";
    private static final String TEST_FILE_NAME = "test.txt";

    @TempDir
    Path tempDirectory;

    /** Starts a local server and verifies authentication, upload, list, download, and delete. */
    @Test
    void serverAndClientAuthenticateAndManageFile() throws Exception {
        Files.createDirectories(Path.of(AppConfig.vaultsDir()));
        // Create the temporary demo credential used by this interaction test.
        Authenticator authenticator = new Authenticator();
        if (authenticator.isUsernameAvailable(TEST_USERNAME)) {
            authenticator.createUser(TEST_USERNAME, TEST_PASSWORD);
        } else {
            authenticator.setPassword(TEST_USERNAME, TEST_PASSWORD);
        }
        Files.deleteIfExists(Path.of(AppConfig.vaultsDir()).resolve(TEST_USERNAME + "/" + TEST_FILE_NAME));

        try (ServerSocket server = new ServerSocket(0)) {
            Thread serverThread = new Thread(() -> {
                for (int connection = 0; connection < 2; connection++) {
                    try (Socket socket = server.accept()) {
                        new ClientHandler(socket).run();
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            byte[] content = Files.readAllBytes(Path.of("src", "test", "resources", TEST_FILE_NAME));
            long initialUsedBytes;
            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {

                // Authenticate the client
                assertEquals(ErrorCode.SUCCESS, client.authenticate(TEST_USERNAME, TEST_PASSWORD));
                Result<StorageUsage> initialUsage = client.getStorageUsage();
                assertEquals(ErrorCode.SUCCESS, initialUsage.errorCode());
                assertEquals(AppConfig.maxVaultStorageBytes(), initialUsage.data().quotaBytes());
                initialUsedBytes = initialUsage.data().usedBytes();

                // Upload the existing test resource
                Path source = Path.of("src", "test", "resources", TEST_FILE_NAME);
                assertEquals(ErrorCode.SUCCESS, client.sendFile(source.toString()));
                Path storedFile = Path.of(AppConfig.vaultsDir())
                        .resolve(TEST_USERNAME)
                        .resolve(TEST_FILE_NAME);
                assertTrue(FileEncryption.hasEncryptionHeader(storedFile));
                Result<StorageUsage> updatedUsage = client.getStorageUsage();
                assertEquals(initialUsage.data().usedBytes() + Files.size(storedFile),
                        updatedUsage.data().usedBytes());

                assertEquals(ErrorCode.AUTHENTICATION_FAILED,
                        client.changePassword("WrongCurrentPassword!789", NEW_TEST_PASSWORD));
                assertEquals(ErrorCode.SUCCESS, client.changePassword(TEST_PASSWORD, NEW_TEST_PASSWORD));
            }

            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {
                assertEquals(ErrorCode.SUCCESS, client.authenticate(TEST_USERNAME, NEW_TEST_PASSWORD));

                // List files in the vault
                Result<List<String>> files = client.listFiles();
                assertEquals(ErrorCode.SUCCESS, files.errorCode());
                assertEquals(List.of(TEST_FILE_NAME), files.data());

                // Download the file
                Path destination = tempDirectory.resolve("download");
                Files.createDirectories(destination);
                assertEquals(ErrorCode.SUCCESS,
                        client.getFile(TEST_FILE_NAME, destination.toString()));
                assertArrayEquals(content, Files.readAllBytes(destination.resolve(TEST_FILE_NAME)));

                // Delete the file
                assertEquals(ErrorCode.SUCCESS, client.deleteFile(TEST_FILE_NAME));
                Result<StorageUsage> afterDelete = client.getStorageUsage();
                assertEquals(initialUsedBytes, afterDelete.data().usedBytes());
            }

            serverThread.join(5000);
        }
    }
}
