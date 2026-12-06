import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import javax.crypto.SecretKey;
import java.security.KeyPair;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests account-key derivation and authenticated client-side file encryption. */
class FileEncryptionTest {
    @TempDir
    Path tempDirectory;

    /** Verifies AES-192 key size, repeatability, and account-specific derivation. */
    @Test
    void derivesAes192KeysUniqueToEachAccount() throws Exception {
        SecretKey first = FileEncryption.deriveKey("alice", "StrongPassword!123");
        SecretKey sameAccount = FileEncryption.deriveKey("alice", "StrongPassword!123");
        SecretKey otherAccount = FileEncryption.deriveKey("bob", "StrongPassword!123");

        assertTrue(first.getEncoded().length == 24);
        assertArrayEquals(first.getEncoded(), sameAccount.getEncoded());
        assertFalse(Arrays.equals(first.getEncoded(), otherAccount.getEncoded()));
    }

    /** Verifies encrypted bytes can be decrypted back to the original file. */
    @Test
    void encryptsAndDecryptsFileContents() throws Exception {
        byte[] content = "Confidential vault file".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        Path source = tempDirectory.resolve("source.txt");
        Files.write(source, content);
        SecretKey key = FileEncryption.deriveKey("alice", "StrongPassword!123");

        Path encrypted = FileEncryption.encrypt(source, key);
        try {
            assertTrue(FileEncryption.hasEncryptionHeader(encrypted));
            assertFalse(Arrays.equals(content, Files.readAllBytes(encrypted)));

            Path destination = tempDirectory.resolve("downloads");
            Files.createDirectories(destination);
            FileEncryption.decrypt(encrypted, destination, "source.txt", key);

            assertArrayEquals(content, Files.readAllBytes(destination.resolve("source.txt")));
        } finally {
            Files.deleteIfExists(encrypted);
        }
    }

    /** Verifies GCM rejects tampering and does not leave a partial plaintext file. */
    @Test
    void rejectsTamperedCiphertextWithoutLeavingPlaintext() throws Exception {
        Path source = tempDirectory.resolve("source.txt");
        Files.writeString(source, "Confidential vault file");
        SecretKey key = FileEncryption.deriveKey("alice", "StrongPassword!123");
        Path encrypted = FileEncryption.encrypt(source, key);
        try {
            byte[] ciphertext = Files.readAllBytes(encrypted);
            ciphertext[ciphertext.length - 1] ^= 1;
            Files.write(encrypted, ciphertext);
            Path destination = tempDirectory.resolve("downloads");
            Files.createDirectories(destination);

            assertThrows(java.io.IOException.class,
                    () -> FileEncryption.decrypt(encrypted, destination, "source.txt", key));
            assertFalse(Files.exists(destination.resolve("source.txt")));
            try (var files = Files.list(destination)) {
                assertTrue(files.findAny().isEmpty());
            }
        } finally {
            Files.deleteIfExists(encrypted);
        }
    }

    @Test
    void generatesIndependentRandomKeysForEachFile() {
        SecretKey first = FileEncryption.generateFileKey();
        SecretKey second = FileEncryption.generateFileKey();

        assertTrue(first.getEncoded().length == 24);
        assertTrue(second.getEncoded().length == 24);
        assertFalse(Arrays.equals(first.getEncoded(), second.getEncoded()));
    }

    @Test
    void wrapsFileKeyWithPublicKeyAndOnlyPrivateKeyUnwrapsIt() throws Exception {
        KeyPair alice = FileEncryption.generateUserKeyPair();
        KeyPair bob = FileEncryption.generateUserKeyPair();
        SecretKey fileKey = FileEncryption.generateFileKey();

        byte[] wrapped = FileEncryption.wrapFileKey(fileKey, alice.getPublic());
        SecretKey restored = FileEncryption.unwrapFileKey(wrapped, alice.getPrivate());

        assertArrayEquals(fileKey.getEncoded(), restored.getEncoded());
        assertThrows(java.security.GeneralSecurityException.class,
                () -> FileEncryption.unwrapFileKey(wrapped, bob.getPrivate()));
    }

    @Test
    void wrapsExistingFileKeyForNewPasswordAndRejectsWrongPassword() throws Exception {
        SecretKey fileKey = FileEncryption.deriveKey("alice", "OriginalPassword!123");
        SecretKey newPasswordKey = FileEncryption.deriveKey("alice", "ReplacementPassword!456");
        byte[] wrappedKey = FileEncryption.wrapFileKey(fileKey, newPasswordKey);
        try {
            SecretKey restoredKey = FileEncryption.unwrapFileKey(wrappedKey, newPasswordKey);
            assertArrayEquals(fileKey.getEncoded(), restoredKey.getEncoded());
            assertThrows(java.security.GeneralSecurityException.class,
                    () -> FileEncryption.unwrapFileKey(wrappedKey,
                            FileEncryption.deriveKey("alice", "IncorrectPassword!789")));
        } finally {
            Arrays.fill(wrappedKey, (byte) 0);
        }
    }
}
