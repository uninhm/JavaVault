import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.zip.ZipFile;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PasswordResetIntegrationTest {
    @TempDir
    Path tempDirectory;

    @Test
    void resetExportsEncryptedFilesBeforeClearingVaultAndChangingPassword() throws Exception {
        String username = "reset_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        String originalPassword = "OriginalReset!123";
        String newPassword = "NewResetPassword!456";
        String fileName = "private.txt";
        byte[] fileContents = "encrypted vault contents".getBytes(StandardCharsets.UTF_8);
        Path sourceFile = tempDirectory.resolve(fileName);
        Files.write(sourceFile, fileContents);

        Authenticator authenticator = new Authenticator();

        try (ServerSocket server = new ServerSocket(0)) {
            Thread serverThread = new Thread(() -> {
                Thread[] handlers = new Thread[2];
                try {
                    for (int index = 0; index < handlers.length; index++) {
                        Socket socket = server.accept();
                        handlers[index] = new Thread(() -> new ClientHandler(socket).run());
                        handlers[index].start();
                    }
                    for (Thread handler : handlers) {
                        handler.join();
                    }
                } catch (IOException exception) {
                    throw new RuntimeException(exception);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException(exception);
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            Path archivePath = tempDirectory.resolve("recovered-export.zip");
            try (Socket socket = new Socket("localhost", server.getLocalPort());
                 DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
                 DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                 SSLClient client = new SSLClient(in, out)) {
                assertEquals(ErrorCode.SUCCESS, client.createUser(username, originalPassword,
                        SecurityQuestions.MOTHER_MAIDEN_NAME, "Example answer one",
                        SecurityQuestions.CHILDHOOD_FRIEND, "Example answer two"));
                assertEquals(ErrorCode.SUCCESS, client.authenticate(username, originalPassword));
                assertEquals(ErrorCode.SUCCESS, client.sendFile(sourceFile.toString()));

                Path storedFile = Path.of(AppConfig.vaultsDir()).resolve(username).resolve(fileName);
                byte[] originalCiphertext = Files.readAllBytes(storedFile);
                assertTrue(FileEncryption.hasEncryptionHeader(storedFile));

                try (Socket resetSocket = new Socket("localhost", server.getLocalPort());
                     DataOutputStream resetOut = new DataOutputStream(
                             new BufferedOutputStream(resetSocket.getOutputStream()));
                     DataInputStream resetIn = new DataInputStream(
                             new BufferedInputStream(resetSocket.getInputStream()));
                     SSLClient resetClient = new SSLClient(resetIn, resetOut)) {
                    Result<Integer> question = resetClient.getPasswordResetQuestion(username);
                    assertEquals(ErrorCode.SUCCESS, question.errorCode());
                    assertEquals(ErrorCode.AUTHENTICATION_FAILED,
                            resetClient.resetPassword(username, question.data(),
                                    "incorrect answer", newPassword, tempDirectory.resolve("failed.zip")));
                    assertTrue(Files.exists(storedFile));

                    Path nonDirectory = tempDirectory.resolve("not-a-directory");
                    Files.writeString(nonDirectory, "not a directory");
                    assertThrows(IOException.class, () -> resetClient.resetPassword(username,
                            question.data(), answerFor(question.data()),
                            newPassword, nonDirectory.resolve("failed-export.zip")));
                    assertTrue(Files.exists(storedFile));
                    assertEquals(AuthenticationResult.AUTHENTICATED,
                            authenticator.authenticateUser(username, originalPassword));

                    Result<Integer> selectedQuestion = resetClient.getPasswordResetQuestion(username);
                    assertEquals(ErrorCode.SUCCESS, selectedQuestion.errorCode());

                    assertEquals(ErrorCode.SUCCESS,
                            resetClient.resetPassword(username, selectedQuestion.data(),
                                    answerFor(selectedQuestion.data()), newPassword, archivePath));
                }

                assertEquals(ErrorCode.NOT_AUTHENTICATED, client.listFiles().errorCode());
                assertEquals(ErrorCode.SUCCESS, client.authenticate(username, newPassword));
                Result<List<String>> filesAfterReset = client.listFiles();
                assertEquals(ErrorCode.SUCCESS, filesAfterReset.errorCode());
                assertEquals(List.of(), filesAfterReset.data());
                try (var filesInVault = Files.list(storedFile.getParent())) {
                    assertEquals(List.of(), filesInVault.toList());
                }

                try (ZipFile zip = new ZipFile(archivePath.toFile())) {
                    try (InputStream usernameEntry = zip.getInputStream(zip.getEntry("username.txt"));
                         InputStream fileEntry = zip.getInputStream(zip.getEntry("files/" + fileName))) {
                        assertEquals(username,
                                new String(usernameEntry.readAllBytes(), StandardCharsets.UTF_8).trim());
                        assertArrayEquals(originalCiphertext, fileEntry.readAllBytes());
                    }
                }
            }
            serverThread.join(5000);
        }
    }

    private static String answerFor(int questionId) {
        return questionId == SecurityQuestions.MOTHER_MAIDEN_NAME
                ? "example answer one" : "EXAMPLE ANSWER TWO";
    }
}
