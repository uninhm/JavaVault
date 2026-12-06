import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.List;

/**
 * Integration-style unit tests for Vault file operations and error cases.
 */
class VaultTest {
    /** Vault instance created for each test in an isolated temporary directory. */
    Vault vault;

    /** JUnit-managed directory used to isolate vault test files. */
    @TempDir
    Path tempDirectory;

    /**
     * Creates a new vault in the temporary directory before every test method.
     */
    @BeforeEach
    void setUp() throws IOException {
        vault = new Vault(tempDirectory.resolve("vault"));
    }

    /**
     * Verifies adding, listing, reading, deleting, and reopening vault files.
     *
     * @throws IOException if a Vault operation fails unexpectedly
     */
    @Test
    void testOperations() throws IOException {
        vault.addFile("file1", "Hello1".getBytes());
        vault.addFile("file2", "Hello2".getBytes());

        // Test that the files were created correctly and the listing works
        assertEquals(
                List.of("file1", "file2"),
                vault.listFiles()
        );

        // Test the contents
        assertEquals(
                "Hello1",
                new String(vault.getFileContent("file1"))
        );
        assertEquals(
                "Hello2",
                new String(vault.getFileContent("file2"))
        );

        vault.delete("file1");

        // Test that the delete works
        assertEquals(
                List.of("file2"),
                vault.listFiles()
        );

        // A new vault on the same directory should find the same files
        Vault vault2 = new Vault(vault.getPath());

        assertEquals(
                List.of("file2"),
                vault2.listFiles()
        );
    }

    /**
     * Verifies that duplicate files and operations on missing files throw
     * the expected {@link IOException} subclasses.
     *
     * @throws IOException if a setup operation fails unexpectedly
     */
    @Test
    void testExceptions() throws IOException {
        // We can't delete a file that doesn't exist
        assertThrows(NoSuchFileException.class,
                () -> vault.delete("file1"));

        // We can't add the same file twice
        vault.addFile("file1", "Hello".getBytes());
        assertThrows(FileAlreadyExistsException.class,
                () -> vault.addFile("file1", "Bye".getBytes()));

        vault.delete("file1");

        // We can't delete a file twice
        assertThrows(NoSuchFileException.class,
                () -> vault.delete("file1"));

        // Test that we can't read a deleted file
        assertThrows(NoSuchFileException.class,
                () -> vault.getFileContent("file1"));
    }

    /**
     * Verifies that file names cannot escape the vault directory.
     *
     * @throws IOException if setup or control operations fail
     */
    @Test
    void rejectsDirectoryTraversalOutsideVault() throws IOException {
        Path outsideFile = tempDirectory.resolve("someone-else.txt");
        Files.writeString(outsideFile, "sensitive");

        String traversalName = "../someone-else.txt";
        assertThrows(IllegalArgumentException.class,
                () -> vault.getFilePath(traversalName));
        assertThrows(IllegalArgumentException.class,
                () -> vault.getFileContent(traversalName));
        assertThrows(IllegalArgumentException.class,
                () -> vault.addFile(traversalName, "malicious".getBytes()));
        assertThrows(IllegalArgumentException.class,
                () -> vault.delete(traversalName));

        assertEquals("sensitive", Files.readString(outsideFile));
    }

    @Test
    void enforcesStorageQuotaAndDeletionFreesSpace() throws Exception {
        vault.addFile("existing.bin", new byte[8]);

        assertThrows(StorageQuotaExceededException.class,
                () -> vault.receiveFile(filePacket("incoming.bin", new byte[3]), 100, 10));
        assertEquals(8, vault.getStorageUsageBytes());
        assertFalse(java.nio.file.Files.exists(vault.getFilePath("incoming.bin")));

        vault.delete("existing.bin");
        vault.receiveFile(filePacket("incoming.bin", new byte[3]), 100, 10);
        assertEquals(3, vault.getStorageUsageBytes());
    }

    @Test
    void restoresOriginalVaultWhenPasswordCommitFails() throws Exception {
        vault.addFile("file.bin", new byte[] {1, 2, 3});
        String migrationId = java.util.UUID.randomUUID().toString();
        Path staging = vault.createRekeyStagingDirectory(migrationId);
        Files.write(staging.resolve("file.bin"), new byte[] {4, 5, 6});

        AuthenticationResult result = vault.replaceRekeyedFiles(staging, migrationId,
                () -> AuthenticationResult.INVALID_CREDENTIALS);

        assertEquals(AuthenticationResult.INVALID_CREDENTIALS, result);
        assertArrayEquals(new byte[] {1, 2, 3}, vault.getFileContent("file.bin"));
        assertFalse(Files.exists(staging));
        vault.discardRekeyStagingDirectory(staging);
    }

    @Test
    void restoresVaultWhenPasswordResetCommitFails() throws Exception {
        vault.addFile("file.bin", new byte[] {7, 8, 9});
        String migrationId = java.util.UUID.randomUUID().toString();
        Path staging = vault.createRekeyStagingDirectory(migrationId);

        AuthenticationResult result = vault.clearAfterPasswordReset(staging, migrationId,
                () -> AuthenticationResult.INVALID_CREDENTIALS);

        assertEquals(AuthenticationResult.INVALID_CREDENTIALS, result);
        assertArrayEquals(new byte[] {7, 8, 9}, vault.getFileContent("file.bin"));
        vault.discardRekeyStagingDirectory(staging);
    }

    @Test
    void recoversInterruptedVaultSwapAccordingToCommittedMigrationId() throws Exception {
        vault.addFile("file.bin", new byte[] {1});
        String migrationId = java.util.UUID.randomUUID().toString();
        Path backup = tempDirectory.resolve(".javatvault-rekey-vault-" + migrationId + "-backup");
        Path staging = vault.createRekeyStagingDirectory(migrationId);
        Files.write(staging.resolve("file.bin"), new byte[] {2});
        Files.move(vault.getPath(), backup, StandardCopyOption.ATOMIC_MOVE);
        Files.move(staging, vault.getPath(), StandardCopyOption.ATOMIC_MOVE);

        vault.recoverRekeyMigrations(null);

        assertArrayEquals(new byte[] {1}, vault.getFileContent("file.bin"));
        assertFalse(Files.exists(backup));

        String committedId = java.util.UUID.randomUUID().toString();
        Path committedBackup = tempDirectory.resolve(
                ".javatvault-rekey-vault-" + committedId + "-backup");
        Path committedStaging = vault.createRekeyStagingDirectory(committedId);
        Files.write(committedStaging.resolve("file.bin"), new byte[] {3});
        Files.move(vault.getPath(), committedBackup, StandardCopyOption.ATOMIC_MOVE);
        Files.move(committedStaging, vault.getPath(), StandardCopyOption.ATOMIC_MOVE);

        vault.recoverRekeyMigrations(committedId);

        assertArrayEquals(new byte[] {3}, vault.getFileContent("file.bin"));
        assertFalse(Files.exists(committedBackup));
    }

    private DataInputStream filePacket(String fileName, byte[] content) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            byte[] name = fileName.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            output.writeInt(name.length);
            output.writeLong(content.length);
            output.write(name);
            output.write(content);
            output.write(MessageDigest.getInstance("SHA-256").digest(content));
        }
        return new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()));
    }
}