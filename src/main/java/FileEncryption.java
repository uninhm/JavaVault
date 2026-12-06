import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.FileAlreadyExistsException;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;

import java.util.Arrays;
import java.util.function.IntConsumer;

import javax.crypto.Cipher;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.Cipher;

/**
 * Encrypts vault files on the client so the server only handles ciphertext.
 *
 * <p>The key is derived from the account credentials; each file uses its own
 * random GCM nonce, stored alongside the encrypted content.</p>
 */
final class FileEncryption {
    private static final byte[] MAGIC = "JVAES192".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KEY_WRAP_MAGIC = "JVKW1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SALT_DOMAIN = "JavaVault file key v1:".getBytes(StandardCharsets.UTF_8);
    private static final String KEY_DERIVATION = "PBKDF2WithHmacSHA256";
    private static final int KEY_DERIVATION_ITERATIONS = 600_000;
    private static final int KEY_BITS = 192;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    static final long ENVELOPE_OVERHEAD_BYTES = MAGIC.length + NONCE_BYTES + TAG_BITS / Byte.SIZE;
    static final int WRAPPED_KEY_BYTES = KEY_WRAP_MAGIC.length + NONCE_BYTES + KEY_BITS / Byte.SIZE + TAG_BITS / Byte.SIZE;
    static final int RSA_WRAPPED_KEY_BYTES = 256;
    private static final int BUFFER_SIZE = 8192;
    private static final SecureRandom RANDOM = new SecureRandom();

    private FileEncryption() {
    }

    /**
     * Generates a fresh random AES-192 key for encrypting one vault file.
     *
     * @return a newly generated file encryption key
     */
    static SecretKey generateFileKey() {
        byte[] keyBytes = new byte[KEY_BITS / Byte.SIZE];
        RANDOM.nextBytes(keyBytes);
        try {
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    /** Generates a 2048-bit RSA key pair used to wrap file keys for an account. */
    static KeyPair generateUserKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, RANDOM);
        return generator.generateKeyPair();
    }

    /** Wraps a random file key with the user's RSA public key using OAEP-SHA-256. */
    static byte[] wrapFileKey(SecretKey fileKey, PublicKey publicKey)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.WRAP_MODE, publicKey);
        return cipher.wrap(fileKey);
    }

    /** Unwraps a random file key with the user's RSA private key using OAEP-SHA-256. */
    static SecretKey unwrapFileKey(byte[] wrappedKey, PrivateKey privateKey)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.UNWRAP_MODE, privateKey);
        return (SecretKey) cipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
    }

    /**
     * Derives the account's AES-192 key without transmitting or persisting it.
     *
     * @param username account name used to separate keys between accounts
     * @param password account password
     * @return the derived AES key
     * @throws GeneralSecurityException if the key derivation algorithms are unavailable
     * @throws IllegalArgumentException if the username or password is invalid
     */
    static SecretKey deriveKey(String username, String password) throws GeneralSecurityException {
        if (username == null || username.isBlank() || password == null) {
            throw new IllegalArgumentException("Username and password are required");
        }

        byte[] salt = Arrays.copyOf(
                MessageDigest.getInstance("SHA-256").digest(concat(SALT_DOMAIN,
                        username.getBytes(StandardCharsets.UTF_8))),
                16);
        // Clear temporary password and salt buffers after PBKDF2 has completed.
        char[] passwordChars = password.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(passwordChars, salt, KEY_DERIVATION_ITERATIONS, KEY_BITS);
        try {
            byte[] key = SecretKeyFactory.getInstance(KEY_DERIVATION).generateSecret(spec).getEncoded();
            return new SecretKeySpec(key, "AES");
        } finally {
            spec.clearPassword();
            Arrays.fill(passwordChars, '\0');
            Arrays.fill(salt, (byte) 0);
        }
    }

    /**
     * Encrypts an existing file key with a password-derived wrapping key.
     *
     * @param fileKey persistent AES key used to encrypt vault files
     * @param wrappingKey key derived from the new account password
     * @return versioned envelope containing the encrypted file key
     * @throws GeneralSecurityException if key wrapping fails
     */
    static byte[] wrapFileKey(SecretKey fileKey, SecretKey wrappingKey) throws GeneralSecurityException {
        byte[] nonce = new byte[NONCE_BYTES];
        byte[] rawFileKey = fileKey.getEncoded();
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, wrappingKey, nonce);
            cipher.updateAAD(KEY_WRAP_MAGIC);
            byte[] encryptedKey = cipher.doFinal(rawFileKey);
            byte[] envelope = new byte[WRAPPED_KEY_BYTES];
            System.arraycopy(KEY_WRAP_MAGIC, 0, envelope, 0, KEY_WRAP_MAGIC.length);
            System.arraycopy(nonce, 0, envelope, KEY_WRAP_MAGIC.length, nonce.length);
            System.arraycopy(encryptedKey, 0, envelope, KEY_WRAP_MAGIC.length + nonce.length,
                    encryptedKey.length);
            Arrays.fill(encryptedKey, (byte) 0);
            return envelope;
        } finally {
            Arrays.fill(nonce, (byte) 0);
            Arrays.fill(rawFileKey, (byte) 0);
        }
    }

    /**
     * Decrypts a previously wrapped file key after a successful password login.
     *
     * @param envelope encrypted file-key envelope
     * @param wrappingKey key derived from the account password
     * @return the original AES file key
     * @throws GeneralSecurityException if the envelope is invalid or cannot be authenticated
     */
    static SecretKey unwrapFileKey(byte[] envelope, SecretKey wrappingKey) throws GeneralSecurityException {
        if (envelope == null || envelope.length != WRAPPED_KEY_BYTES
                || !MessageDigest.isEqual(KEY_WRAP_MAGIC,
                        Arrays.copyOfRange(envelope, 0, KEY_WRAP_MAGIC.length))) {
            throw new GeneralSecurityException("Invalid wrapped file key");
        }

        int nonceOffset = KEY_WRAP_MAGIC.length;
        byte[] nonce = Arrays.copyOfRange(envelope, nonceOffset, nonceOffset + NONCE_BYTES);
        byte[] encryptedKey = Arrays.copyOfRange(envelope, nonceOffset + NONCE_BYTES, envelope.length);
        try {
            Cipher cipher = cipher(Cipher.DECRYPT_MODE, wrappingKey, nonce);
            cipher.updateAAD(KEY_WRAP_MAGIC);
            byte[] rawFileKey = cipher.doFinal(encryptedKey);
            if (rawFileKey.length != KEY_BITS / Byte.SIZE) {
                Arrays.fill(rawFileKey, (byte) 0);
                throw new GeneralSecurityException("Invalid wrapped file key length");
            }
            try {
                return new SecretKeySpec(rawFileKey, "AES");
            } finally {
                Arrays.fill(rawFileKey, (byte) 0);
            }
        } finally {
            Arrays.fill(nonce, (byte) 0);
            Arrays.fill(encryptedKey, (byte) 0);
        }
    }

    /**
     * Encrypts a source file to a temporary file with a fresh AES-GCM nonce.
     *
     * @param source plaintext file to encrypt
     * @param key AES key used for encryption
     * @return path to the temporary encrypted file; the caller must delete it
     * @throws IOException if the source cannot be read or encryption fails
     */
    static Path encrypt(Path source, SecretKey key) throws IOException {
        return encrypt(source, key, progress -> { });
    }

    /**
     * Encrypts a file and reports the percentage of plaintext processed.
     *
     * @param source plaintext file to encrypt
     * @param key AES key used for encryption
     * @param progress callback receiving values from 0 to 100
     * @return path to the temporary encrypted file; the caller must delete it
     * @throws IOException if the source cannot be read or encryption fails
     */
    static Path encrypt(Path source, SecretKey key, IntConsumer progress) throws IOException {
        Path encrypted = Files.createTempFile("javatvault-encrypted-", ".tmp");
        long sourceSize = Files.size(source);
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, key, nonce);
            try (OutputStream raw = new BufferedOutputStream(Files.newOutputStream(encrypted))) {
                // Prefix the ciphertext with a format marker and the nonce required for decryption.
                raw.write(MAGIC);
                raw.write(nonce);
                try (CipherOutputStream encryptedOutput = new CipherOutputStream(raw, cipher);
                     InputStream input = new BufferedInputStream(Files.newInputStream(source))) {
                    byte[] buffer = new byte[BUFFER_SIZE];
                    long processed = 0;
                    int count;
                    progress.accept(0);
                    while ((count = input.read(buffer)) != -1) {
                        encryptedOutput.write(buffer, 0, count);
                        processed += count;
                        progress.accept(sourceSize == 0 ? 100 : (int) (processed * 100 / sourceSize));
                    }
                }
            }
            return encrypted;
        } catch (GeneralSecurityException | IOException exception) {
            Files.deleteIfExists(encrypted);
            if (exception instanceof IOException ioException) {
                throw ioException;
            }
            throw new IOException("Could not encrypt file", exception);
        } finally {
            Arrays.fill(nonce, (byte) 0);
        }
    }

    /**
     * Authenticates and decrypts a vault file into its destination directory.
     *
     * @param encrypted encrypted file received from the server
     * @param destinationDirectory directory for the resulting plaintext file
     * @param fileName expected safe filename
     * @param key AES key used for decryption
     * @throws IOException if the format, authentication tag, path, or file operation is invalid
     */
    static void decrypt(Path encrypted, Path destinationDirectory, String fileName, SecretKey key)
            throws IOException {
        Path directory = destinationDirectory.toAbsolutePath().normalize();
        Path target = directory.resolve(fileName).normalize();
        if (!target.getParent().equals(directory) || target.equals(directory)
                || fileName.equals(".") || fileName.equals("..")) {
            throw new IOException("Invalid file name");
        }
        if (Files.exists(target)) {
            throw new FileAlreadyExistsException(target.toString());
        }

        Path plaintext = Files.createTempFile(directory, ".javatvault-", ".tmp");
        try {
            byte[] nonce = new byte[NONCE_BYTES];
            try (InputStream raw = new BufferedInputStream(Files.newInputStream(encrypted))) {
                byte[] magic = raw.readNBytes(MAGIC.length);
                if (!MessageDigest.isEqual(magic, MAGIC)) {
                    throw new IOException("File is not encrypted with the supported AES format");
                }
                if (raw.readNBytes(nonce, 0, nonce.length) != nonce.length) {
                    throw new IOException("Encrypted file is truncated");
                }

                Cipher cipher = cipher(Cipher.DECRYPT_MODE, key, nonce);
                try (OutputStream output = new BufferedOutputStream(Files.newOutputStream(plaintext))) {
                    byte[] buffer = new byte[BUFFER_SIZE];
                    int count;
                    // GCM verifies the complete authentication tag only when doFinal is called.
                    while ((count = raw.read(buffer)) != -1) {
                        byte[] decrypted = cipher.update(buffer, 0, count);
                        if (decrypted != null) {
                            output.write(decrypted);
                            Arrays.fill(decrypted, (byte) 0);
                        }
                    }
                    byte[] finalBlock = cipher.doFinal();
                    output.write(finalBlock);
                    Arrays.fill(finalBlock, (byte) 0);
                } finally {
                    Arrays.fill(nonce, (byte) 0);
                }
            } catch (GeneralSecurityException exception) {
                throw new IOException("Could not decrypt file", exception);
            }

            Files.move(plaintext, target);
        } catch (IOException | RuntimeException exception) {
            Files.deleteIfExists(plaintext);
            throw exception;
        }
    }

    /**
     * Checks whether a file begins with the JavaVault encrypted-file marker.
     *
     * @param file file to inspect
     * @return {@code true} if the marker is present
     * @throws IOException if the file cannot be read
     */
    static boolean hasEncryptionHeader(Path file) throws IOException {
        try (InputStream input = Files.newInputStream(file)) {
            return MessageDigest.isEqual(input.readNBytes(MAGIC.length), MAGIC);
        }
    }

    /** Creates and initializes an AES-GCM cipher for the requested operation. */
    private static Cipher cipher(int mode, SecretKey key, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, nonce));
        return cipher;
    }

    /** Concatenates two byte arrays for the account-specific PBKDF2 salt input. */
    private static byte[] concat(byte[] first, byte[] second) {
        byte[] joined = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, joined, first.length, second.length);
        return joined;
    }
}
