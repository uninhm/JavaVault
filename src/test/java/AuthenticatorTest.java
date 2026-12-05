import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests SQLite user creation, password updates, and credential verification. */
class AuthenticatorTest {
    @TempDir
    Path tempDirectory;

    private Path databasePath;
    private Authenticator authenticator;

    /** Creates an isolated database before each test. */
    @BeforeEach
    void setUp() {
        databasePath = tempDirectory.resolve("users.db");
        authenticator = new Authenticator(databasePath);
    }

    /** Creates a user and verifies that the password can be checked. */
    @Test
    void createsAndChecksUser() {
        authenticator.createUser("alice", "secret-password");

        assertTrue(authenticator.checkPassword("alice", "secret-password"));
        assertFalse(authenticator.checkPassword("alice", "wrong-password"));
        assertFalse(authenticator.checkPassword("unknown", "secret-password"));
    }

    /** Updates a password and prevents the old password from authenticating. */
    @Test
    void changesPassword() {
        authenticator.createUser("bob", "old-password");
        authenticator.setPassword("bob", "new-password");

        assertFalse(authenticator.checkPassword("bob", "old-password"));
        assertTrue(authenticator.checkPassword("bob", "new-password"));
    }

    /** Supports creating a user first and setting a password later. */
    @Test
    void createsPasswordlessUserThenSetsPassword() {
        authenticator.createUser("charlie");
        assertFalse(authenticator.checkPassword("charlie", "anything"));

        authenticator.setPassword("charlie", "password");
        assertTrue(authenticator.checkPassword("charlie", "password"));
    }

    /** Rejects duplicate users and password changes for unknown users. */
    @Test
    void rejectsInvalidUserOperations() {
        authenticator.createUser("alice", "secret");

        assertThrows(IllegalStateException.class,
                () -> authenticator.createUser("alice", "another-secret"));
        assertThrows(IllegalArgumentException.class,
                () -> authenticator.setPassword("unknown", "secret"));
    }

    /** Confirms that plaintext passwords are not stored in SQLite. */
    @Test
    void storesOnlyHashedPassword() throws Exception {
        authenticator.createUser("alice", "plaintext-value");

        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + databasePath);
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(
                     "SELECT password_hash FROM users WHERE username = 'alice'")) {
            result.next();
            String storedHash = result.getString("password_hash");

            assertFalse(storedHash.contains("plaintext-value"));
            assertTrue(storedHash.startsWith("pbkdf2-sha256$"));
        }

        assertTrue(Files.exists(databasePath));
    }
}
