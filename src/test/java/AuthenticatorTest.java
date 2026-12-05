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
        authenticator.createUser("alice", "StrongPassword!1");

        assertTrue(authenticator.checkPassword("alice", "StrongPassword!1"));
        assertFalse(authenticator.checkPassword("alice", "wrong-password"));
        assertFalse(authenticator.checkPassword("unknown", "secret-password"));
    }

    /** Updates a password and prevents the old password from authenticating. */
    @Test
    void changesPassword() {
        authenticator.createUser("bob", "OldPassword!123");
        authenticator.setPassword("bob", "NewPassword!456");

        assertFalse(authenticator.checkPassword("bob", "OldPassword!123"));
        assertTrue(authenticator.checkPassword("bob", "NewPassword!456"));
    }

    /** Supports creating a user first and setting a strong password later. */
    @Test
    void createsPasswordlessUserThenSetsPassword() {
        authenticator.createUser("charlie");
        assertFalse(authenticator.checkPassword("charlie", "anything"));

        authenticator.setPassword("charlie", "StrongCharlie!2");
        assertTrue(authenticator.checkPassword("charlie", "StrongCharlie!2"));
    }

    /** Rejects duplicate users, weak passwords, and password changes for unknown users. */
    @Test
    void rejectsInvalidUserOperations() {
        authenticator.createUser("alice", "StrongAlice!123");

        assertThrows(IllegalStateException.class,
                () -> authenticator.createUser("alice", "AnotherStrong!456"));
        assertThrows(IllegalArgumentException.class,
                () -> authenticator.createUser("weak-user", "weakpassword"));
        assertThrows(IllegalArgumentException.class,
                () -> authenticator.setPassword("unknown", "StrongUnknown!789"));
    }

    /** Confirms that plaintext passwords are not stored in SQLite. */
    @Test
    void storesOnlyHashedPassword() throws Exception {
        authenticator.createUser("alice", "PlaintextValue!123");

        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + databasePath);
             Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery(
                     "SELECT password_hash FROM users WHERE username = 'alice'")) {
            result.next();
            String storedHash = result.getString("password_hash");

            assertFalse(storedHash.contains("PlaintextValue!123"));
            assertTrue(storedHash.startsWith("pbkdf2-sha256$"));
        }

        assertTrue(Files.exists(databasePath));
    }
}
