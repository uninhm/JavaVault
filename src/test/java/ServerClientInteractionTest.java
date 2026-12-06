import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** End-to-end test of authentication and vault operations over a socket.
 * The server creates no demo account; reset this test's own credential fixture. */
class ServerClientInteractionTest {
    private static final String TEST_USERNAME = "javatest_f7C91xQm_4Z2";
    private static final String TEST_PASSWORD = "StrongTestUser!123";
    private static final String NEW_TEST_PASSWORD = "NewStrongTestUser!456";
    private static final String TRAVERSAL_TEST_USERNAME = "javatest_traversal_A8";
    private static final String EXTERNAL_TEST_USERNAME = "javatest_external_B9";
    private static final String LEGACY_FILE_KEY_PASSWORD = "LegacyFileKey!789";
    private static final String TEST_FILE_NAME = "test.txt";
    private static final String SECOND_TEST_FILE_NAME = "second-test.txt";

    @TempDir
    Path tempDirectory;

    /**
     * Verifies that a client cannot download or delete a file outside its vault
     * by supplying a directory-traversal file name.
     *
     * @throws Exception if setup or socket communication fails
     */
    @Test
    void clientCannotAccessOrDeleteExternalVaultFile() throws Exception {
        Authenticator authenticator = new Authenticator();
        if (authenticator.isUsernameAvailable(TRAVERSAL_TEST_USERNAME)) {
            authenticator.createUser(TRAVERSAL_TEST_USERNAME, TEST_PASSWORD);
        } else {
            authenticator.setPassword(TRAVERSAL_TEST_USERNAME, TEST_PASSWORD);
        }

        Path vaultsDirectory = Path.of(AppConfig.vaultsDir());
        Files.createDirectories(vaultsDirectory);
        Path externalFile = vaultsDirectory.resolve(EXTERNAL_TEST_USERNAME)
                .resolve("external.txt");
        Files.createDirectories(externalFile.getParent());
        Files.writeString(externalFile, "outside-account-secret");

        try (ServerSocket server = new ServerSocket(0)) {
            Thread serverThread = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    new ClientHandler(socket).run();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(
                         new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(
                         new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {
                assertEquals(ErrorCode.SUCCESS,
                        client.authenticate(TRAVERSAL_TEST_USERNAME, TEST_PASSWORD));

                String traversalName = "../" + EXTERNAL_TEST_USERNAME + "/external.txt";
                assertEquals(ErrorCode.INVALID_OPERATION,
                        client.getFile(traversalName, tempDirectory.resolve("download").toString()));
                assertEquals(ErrorCode.INVALID_OPERATION,
                        client.deleteFile(traversalName));
            }

            serverThread.join(5000);
        }

        assertEquals("outside-account-secret", Files.readString(externalFile));
        assertFalse(Files.exists(tempDirectory.resolve("download").resolve("external.txt")));
    }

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
        Files.deleteIfExists(Path.of(AppConfig.vaultsDir())
                .resolve(TEST_USERNAME + "/" + SECOND_TEST_FILE_NAME));
        byte[] legacyWrappedKey = FileEncryption.wrapFileKey(
                FileEncryption.deriveKey(TEST_USERNAME, LEGACY_FILE_KEY_PASSWORD),
                FileEncryption.deriveKey(TEST_USERNAME, TEST_PASSWORD));
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + AppConfig.databasePath());
             PreparedStatement statement = connection.prepareStatement(
                     "UPDATE users SET file_key_wrap = ? WHERE username = ?")) {
            statement.setBytes(1, legacyWrappedKey);
            statement.setString(2, TEST_USERNAME);
            statement.executeUpdate();
        } finally {
            java.util.Arrays.fill(legacyWrappedKey, (byte) 0);
        }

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
            byte[] secondContent = "second confidential file".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] originalCiphertext;
            byte[] originalSecondCiphertext;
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
                Path secondSource = tempDirectory.resolve(SECOND_TEST_FILE_NAME);
                Files.write(secondSource, secondContent);
                assertEquals(ErrorCode.SUCCESS, client.sendFile(secondSource.toString()));
                Path storedFile = Path.of(AppConfig.vaultsDir())
                        .resolve(TEST_USERNAME)
                        .resolve(TEST_FILE_NAME);
                Path storedSecondFile = storedFile.resolveSibling(SECOND_TEST_FILE_NAME);
                assertTrue(FileEncryption.hasEncryptionHeader(storedFile));
                originalCiphertext = Files.readAllBytes(storedFile);
                originalSecondCiphertext = Files.readAllBytes(storedSecondFile);
                Result<StorageUsage> updatedUsage = client.getStorageUsage();
                assertEquals(initialUsage.data().usedBytes()
                                + Files.size(storedFile) + Files.size(storedSecondFile),
                        updatedUsage.data().usedBytes());

                Path originalPasswordExport = tempDirectory.resolve("original-password-export.zip");
                client.exportData(originalPasswordExport);
                try (ZipFile zip = new ZipFile(originalPasswordExport.toFile())) {
                    assertTrue(zip.getEntry("file-key.wrap") == null);
                    assertEquals(List.of("DECRYPTION_GUIDE.txt", "files/" + SECOND_TEST_FILE_NAME,
                                    "files/" + TEST_FILE_NAME, "username.txt"),
                            zip.stream().map(ZipEntry::getName).sorted().toList());
                    Path exportedEncryptedFile = tempDirectory.resolve("legacy-exported-file");
                    byte[] exportedCiphertext = readZipEntry(zip, "files/" + TEST_FILE_NAME);
                    assertArrayEquals(originalCiphertext, exportedCiphertext);
                    Files.write(exportedEncryptedFile, exportedCiphertext);
                    Path restoredFiles = tempDirectory.resolve("legacy-restored-files");
                    Files.createDirectories(restoredFiles);
                    FileEncryption.decrypt(exportedEncryptedFile, restoredFiles, TEST_FILE_NAME,
                            FileEncryption.deriveKey(TEST_USERNAME, LEGACY_FILE_KEY_PASSWORD));
                    assertArrayEquals(content, Files.readAllBytes(restoredFiles.resolve(TEST_FILE_NAME)));
                    Path exportedSecondFile = tempDirectory.resolve("legacy-exported-second-file");
                    byte[] exportedSecondCiphertext = readZipEntry(zip,
                            "files/" + SECOND_TEST_FILE_NAME);
                    assertArrayEquals(originalSecondCiphertext, exportedSecondCiphertext);
                    Files.write(exportedSecondFile, exportedSecondCiphertext);
                    FileEncryption.decrypt(exportedSecondFile, restoredFiles, SECOND_TEST_FILE_NAME,
                            FileEncryption.deriveKey(TEST_USERNAME, LEGACY_FILE_KEY_PASSWORD));
                    assertArrayEquals(secondContent,
                            Files.readAllBytes(restoredFiles.resolve(SECOND_TEST_FILE_NAME)));
                }

                assertEquals(ErrorCode.AUTHENTICATION_FAILED,
                        client.changePassword("WrongCurrentPassword!789", NEW_TEST_PASSWORD));
                assertArrayEquals(originalCiphertext, Files.readAllBytes(storedFile));
                assertArrayEquals(originalSecondCiphertext, Files.readAllBytes(storedSecondFile));
                assertEquals(ErrorCode.SUCCESS, client.changePassword(TEST_PASSWORD, NEW_TEST_PASSWORD));
                assertFalse(java.util.Arrays.equals(originalCiphertext, Files.readAllBytes(storedFile)));
                assertFalse(java.util.Arrays.equals(originalSecondCiphertext, Files.readAllBytes(storedSecondFile)));
            }

            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {
                assertEquals(ErrorCode.SUCCESS, client.authenticate(TEST_USERNAME, NEW_TEST_PASSWORD));

                // List files in the vault
                Result<List<String>> files = client.listFiles();
                assertEquals(ErrorCode.SUCCESS, files.errorCode());
                assertEquals(List.of(SECOND_TEST_FILE_NAME, TEST_FILE_NAME), files.data());

                // Download the file
                Path destination = tempDirectory.resolve("download");
                Files.createDirectories(destination);
                assertEquals(ErrorCode.SUCCESS,
                        client.getFile(TEST_FILE_NAME, destination.toString()));
                assertArrayEquals(content, Files.readAllBytes(destination.resolve(TEST_FILE_NAME)));

                Path exportArchive = tempDirectory.resolve("account-export.zip");
                client.exportData(exportArchive);
                try (ZipFile zip = new ZipFile(exportArchive.toFile())) {
                    assertEquals(TEST_USERNAME,
                            new String(readZipEntry(zip, "username.txt")).trim());
                    assertTrue(zip.getEntry("file-key.wrap") == null);
                    assertTrue(new String(readZipEntry(zip, "DECRYPTION_GUIDE.txt"))
                            .contains("byte-for-byte copies of the encrypted files"));

                    Path exportedEncryptedFile = tempDirectory.resolve("exported-encrypted-file");
                    byte[] exportedCiphertext = readZipEntry(zip, "files/" + TEST_FILE_NAME);
                    assertArrayEquals(Files.readAllBytes(
                            Path.of(AppConfig.vaultsDir()).resolve(TEST_USERNAME).resolve(TEST_FILE_NAME)),
                            exportedCiphertext);
                    Files.write(exportedEncryptedFile, exportedCiphertext);
                    Path restoredFiles = tempDirectory.resolve("restored-from-export");
                    Files.createDirectories(restoredFiles);
                    FileEncryption.decrypt(exportedEncryptedFile, restoredFiles,
                            TEST_FILE_NAME, FileEncryption.deriveKey(TEST_USERNAME, NEW_TEST_PASSWORD));
                    assertArrayEquals(content, Files.readAllBytes(restoredFiles.resolve(TEST_FILE_NAME)));
                    Path exportedSecondFile = tempDirectory.resolve("exported-second-file");
                    byte[] exportedSecondCiphertext = readZipEntry(zip,
                            "files/" + SECOND_TEST_FILE_NAME);
                    assertArrayEquals(Files.readAllBytes(
                            Path.of(AppConfig.vaultsDir()).resolve(TEST_USERNAME).resolve(SECOND_TEST_FILE_NAME)),
                            exportedSecondCiphertext);
                    Files.write(exportedSecondFile, exportedSecondCiphertext);
                    FileEncryption.decrypt(exportedSecondFile, restoredFiles, SECOND_TEST_FILE_NAME,
                            FileEncryption.deriveKey(TEST_USERNAME, NEW_TEST_PASSWORD));
                    assertArrayEquals(secondContent,
                            Files.readAllBytes(restoredFiles.resolve(SECOND_TEST_FILE_NAME)));
                }

                // Delete the file
                assertEquals(ErrorCode.SUCCESS, client.deleteFile(TEST_FILE_NAME));
                assertEquals(ErrorCode.SUCCESS, client.deleteFile(SECOND_TEST_FILE_NAME));
                Result<StorageUsage> afterDelete = client.getStorageUsage();
                assertEquals(initialUsedBytes, afterDelete.data().usedBytes());
            }

            serverThread.join(5000);
        }
    }

    private static byte[] readZipEntry(ZipFile zip, String entryName) throws IOException {
        try (InputStream input = zip.getInputStream(zip.getEntry(entryName))) {
            return input.readAllBytes();
        }
    }
}
