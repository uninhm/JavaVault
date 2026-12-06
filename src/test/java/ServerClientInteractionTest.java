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
import java.util.List;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end tests for authentication and vault operations over plain sockets.
 * Each test prepares or resets its own server-side credential fixture.
 */
class ServerClientInteractionTest {
    private static final String TEST_USERNAME = "javatest_f7C91xQm_4Z2";
    private static final String TEST_PASSWORD = "StrongTestUser!123";
    private static final String NEW_TEST_PASSWORD = "NewStrongTestUser!456";
    private static final String TRAVERSAL_TEST_USERNAME = "javatest_traversal_A8";
    private static final String EXTERNAL_TEST_USERNAME = "javatest_external_B9";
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
        // Prepare the traversal test account.
        Authenticator authenticator = new Authenticator();
        if (authenticator.isUsernameAvailable(TRAVERSAL_TEST_USERNAME)) {
            authenticator.createUser(TRAVERSAL_TEST_USERNAME, TEST_PASSWORD);
        } else {
            authenticator.setPassword(TRAVERSAL_TEST_USERNAME, TEST_PASSWORD);
        }

        // Create a file outside the traversal account's vault.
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
        // Prepare isolated account and vault fixture data.
        Files.createDirectories(Path.of(AppConfig.vaultsDir()));
        Authenticator authenticator = new Authenticator();
        if (authenticator.isUsernameAvailable(TEST_USERNAME)) {
            authenticator.createUser(TEST_USERNAME, TEST_PASSWORD);
        } else {
            authenticator.setPassword(TEST_USERNAME, TEST_PASSWORD);
        }
        // Remove stale files before the upload run.
        Files.deleteIfExists(Path.of(AppConfig.vaultsDir())
                .resolve(TEST_USERNAME + "/" + TEST_FILE_NAME));
        Files.deleteIfExists(Path.of(AppConfig.vaultsDir())
                .resolve(TEST_USERNAME + "/" + SECOND_TEST_FILE_NAME));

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

            // First connection: authenticate, upload, export, and change password.
            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {

                // Authenticate and check initial storage.
                assertEquals(ErrorCode.SUCCESS, client.authenticate(TEST_USERNAME, TEST_PASSWORD));
                Result<StorageUsage> initialUsage = client.getStorageUsage();
                assertEquals(ErrorCode.SUCCESS, initialUsage.errorCode());
                assertEquals(AppConfig.maxVaultStorageBytes(), initialUsage.data().quotaBytes());
                initialUsedBytes = initialUsage.data().usedBytes();

                // Upload both test files and capture their stored ciphertext.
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

                // Export before password change and verify byte-for-byte ciphertext.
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
                    byte[] exportedCiphertext = readZipEntry(zip, "files/" + TEST_FILE_NAME);
                    assertArrayEquals(originalCiphertext, exportedCiphertext);
                    byte[] exportedSecondCiphertext = readZipEntry(zip,
                            "files/" + SECOND_TEST_FILE_NAME);
                    assertArrayEquals(originalSecondCiphertext, exportedSecondCiphertext);
                }

                // Verify rejected credentials and that password change preserves stored ciphertext.
                assertEquals(ErrorCode.AUTHENTICATION_FAILED,
                        client.changePassword("WrongCurrentPassword!789", NEW_TEST_PASSWORD));
                assertArrayEquals(originalCiphertext, Files.readAllBytes(storedFile));
                assertArrayEquals(originalSecondCiphertext, Files.readAllBytes(storedSecondFile));
                assertEquals(ErrorCode.SUCCESS, client.changePassword(TEST_PASSWORD, NEW_TEST_PASSWORD));
                assertArrayEquals(originalCiphertext, Files.readAllBytes(storedFile));
                assertArrayEquals(originalSecondCiphertext, Files.readAllBytes(storedSecondFile));
            }

            // Second connection: authenticate with the new password and continue operations.
            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {
                assertEquals(ErrorCode.SUCCESS, client.authenticate(TEST_USERNAME, NEW_TEST_PASSWORD));

                // List and download files through the re-opened connection.
                Result<List<String>> files = client.listFiles();
                assertEquals(ErrorCode.SUCCESS, files.errorCode());
                assertEquals(List.of(SECOND_TEST_FILE_NAME, TEST_FILE_NAME), files.data());

                // Verify downloaded plaintext.
                Path destination = tempDirectory.resolve("download");
                Files.createDirectories(destination);
                assertEquals(ErrorCode.SUCCESS,
                        client.getFile(TEST_FILE_NAME, destination.toString()));
                assertArrayEquals(content, Files.readAllBytes(destination.resolve(TEST_FILE_NAME)));

                // Export again and verify stored ciphertext is preserved.
                Path exportArchive = tempDirectory.resolve("account-export.zip");
                client.exportData(exportArchive);
                try (ZipFile zip = new ZipFile(exportArchive.toFile())) {
                    assertEquals(TEST_USERNAME,
                            new String(readZipEntry(zip, "username.txt")).trim());
                    assertTrue(zip.getEntry("file-key.wrap") == null);
                    assertTrue(new String(readZipEntry(zip, "DECRYPTION_GUIDE.txt"))
                            .contains("byte-for-byte copies of the encrypted files"));

                    Path exportedEncryptedFile = tempDirectory.resolve("exported-encrypted-file-before-change");
                    byte[] exportedCiphertext = readZipEntry(zip, "files/" + TEST_FILE_NAME);
                    assertArrayEquals(originalCiphertext, exportedCiphertext);
                    Files.write(exportedEncryptedFile, exportedCiphertext);

                    Path exportedSecondFile = tempDirectory.resolve("exported-second-file-before-change");
                    byte[] exportedSecondCiphertext = readZipEntry(zip,
                            "files/" + SECOND_TEST_FILE_NAME);
                    assertArrayEquals(originalSecondCiphertext, exportedSecondCiphertext);
                    Files.write(exportedSecondFile, exportedSecondCiphertext);
                }

                // Delete both files and verify storage usage is restored.
                assertEquals(ErrorCode.SUCCESS, client.deleteFile(TEST_FILE_NAME));
                assertEquals(ErrorCode.SUCCESS, client.deleteFile(SECOND_TEST_FILE_NAME));
                Result<StorageUsage> afterDelete = client.getStorageUsage();
                assertEquals(initialUsedBytes, afterDelete.data().usedBytes());
            }

            serverThread.join(5000);
        }
    }

    @Test
    void sharesEncryptedFileIntoRecipientVaultWithRecipientWrappedKey() throws Exception {
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String ownerUsername = "share_o_" + suffix;
        String recipientUsername = "share_r_" + suffix;
        String password = "StrongSharingTest!123";
        String previousUserHome = System.getProperty("user.home");
        System.setProperty("user.home", tempDirectory.toString());

        Path source = tempDirectory.resolve("shared.txt");
        byte[] plaintext = "Confidential shared content".getBytes(
                java.nio.charset.StandardCharsets.UTF_8);
        Files.write(source, plaintext);
        Path ownerVault = Path.of(AppConfig.vaultsDir()).resolve(ownerUsername);
        Path recipientVault = Path.of(AppConfig.vaultsDir()).resolve(recipientUsername);

        try (ServerSocket server = new ServerSocket(0)) {
            Thread serverThread = new Thread(() -> {
                for (int connection = 0; connection < 2; connection++) {
                    try {
                        Socket accepted = server.accept();
                        Thread handler = new Thread(() -> new ClientHandler(accepted).run());
                        handler.setDaemon(true);
                        handler.start();
                    } catch (IOException exception) {
                        throw new RuntimeException(exception);
                    }
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            try (Socket ownerSocket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream ownerOut = new DataOutputStream(
                         new BufferedOutputStream(ownerSocket.getOutputStream()));
                 DataInputStream ownerIn = new DataInputStream(
                         new BufferedInputStream(ownerSocket.getInputStream()));
                 SSLClient owner = new SSLClient(ownerIn, ownerOut);
                 Socket recipientSocket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream recipientOut = new DataOutputStream(
                         new BufferedOutputStream(recipientSocket.getOutputStream()));
                 DataInputStream recipientIn = new DataInputStream(
                         new BufferedInputStream(recipientSocket.getInputStream()));
                 SSLClient recipient = new SSLClient(recipientIn, recipientOut)) {
                assertEquals(ErrorCode.SUCCESS, owner.createUser(ownerUsername, password,
                        SecurityQuestions.MOTHER_MAIDEN_NAME, "owner answer one",
                        SecurityQuestions.CHILDHOOD_FRIEND, "owner answer two"));
                assertEquals(ErrorCode.SUCCESS, owner.authenticate(ownerUsername, password));
                assertEquals(ErrorCode.SUCCESS, recipient.createUser(recipientUsername, password,
                        SecurityQuestions.MOTHER_MAIDEN_NAME, "recipient answer one",
                        SecurityQuestions.CHILDHOOD_FRIEND, "recipient answer two"));
                assertEquals(ErrorCode.SUCCESS, recipient.authenticate(recipientUsername, password));
                assertEquals(ErrorCode.SUCCESS, owner.sendFile(source.toString()));

                Path originalCiphertext = ownerVault.resolve("shared.txt");
                byte[] encryptedFile = Files.readAllBytes(originalCiphertext);
                assertFalse(java.util.Arrays.equals(plaintext, encryptedFile));
                assertEquals(ErrorCode.SUCCESS, owner.shareFile("shared.txt", recipientUsername));
                assertEquals(ErrorCode.USER_NOT_FOUND,
                        owner.shareFile("shared.txt", "missing-share-user"));
                assertEquals(ErrorCode.FILE_ALREADY_EXISTS,
                        owner.shareFile("shared.txt", recipientUsername));

                Path copiedCiphertext = recipientVault.resolve("shared.txt");
                assertArrayEquals(encryptedFile, Files.readAllBytes(copiedCiphertext));
                Result<List<String>> recipientFiles = recipient.listFiles();
                assertEquals(ErrorCode.SUCCESS, recipientFiles.errorCode());
                assertEquals(List.of("shared.txt"), recipientFiles.data());

                Path downloadDirectory = tempDirectory.resolve("recipient-download");
                assertEquals(ErrorCode.SUCCESS,
                        recipient.getFile("shared.txt", downloadDirectory.toString()));
                assertArrayEquals(plaintext,
                        Files.readAllBytes(downloadDirectory.resolve("shared.txt")));

                assertEquals(ErrorCode.SUCCESS, recipient.deleteFile("shared.txt"));
                assertTrue(Files.exists(originalCiphertext));
            }
            serverThread.join(5000);
        } finally {
            if (previousUserHome == null) {
                System.clearProperty("user.home");
            } else {
                System.setProperty("user.home", previousUserHome);
            }
            Files.deleteIfExists(ownerVault.resolve("shared.txt"));
            Files.deleteIfExists(ownerVault);
            Files.deleteIfExists(recipientVault.resolve("shared.txt"));
            Files.deleteIfExists(recipientVault);
        }
    }

    /** Reads a named entry completely from an export archive. */
    private static byte[] readZipEntry(ZipFile zip, String entryName) throws IOException {
        try (InputStream input = zip.getInputStream(zip.getEntry(entryName))) {
            return input.readAllBytes();
        }
    }
}
