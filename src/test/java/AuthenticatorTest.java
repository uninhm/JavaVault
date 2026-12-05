import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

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

    @Test
    void migratesExistingUserDatabaseToAddLockoutFields() throws Exception {
        Path legacyDatabase = tempDirectory.resolve("legacy-users.db");
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + legacyDatabase);
             Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE users (username TEXT PRIMARY KEY, password_hash TEXT)");
        }

        Authenticator migratedAuthenticator = new Authenticator(legacyDatabase);
        migratedAuthenticator.createUser("legacy-user", "StrongLegacy!123");
        assertTrue(migratedAuthenticator.checkPassword("legacy-user", "StrongLegacy!123"));
        assertFalse(migratedAuthenticator.checkPassword("legacy-user", "wrong-password"));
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

    @Test
    void locksAccountAfterFiveConsecutiveFailuresAndUnlocksAfterFiveMinutes() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        Authenticator timedAuthenticator = new Authenticator(databasePath, clock);
        timedAuthenticator.createUser("locked-user", "StrongPassword!123");

        for (int attempt = 0; attempt < 4; attempt++) {
            assertEquals(AuthenticationResult.INVALID_CREDENTIALS,
                    timedAuthenticator.authenticateUser("locked-user", "wrong-password"));
        }
        assertEquals(AuthenticationResult.ACCOUNT_LOCKED,
                timedAuthenticator.authenticateUser("locked-user", "wrong-password"));
        Authenticator restartedAuthenticator = new Authenticator(databasePath, clock);
        assertEquals(AuthenticationResult.ACCOUNT_LOCKED,
                restartedAuthenticator.authenticateUser("locked-user", "StrongPassword!123"));

        clock.advanceSeconds(5 * 60);
        assertEquals(AuthenticationResult.AUTHENTICATED,
                restartedAuthenticator.authenticateUser("locked-user", "StrongPassword!123"));
        assertEquals(AuthenticationResult.INVALID_CREDENTIALS,
                timedAuthenticator.authenticateUser("locked-user", "wrong-password"));
        assertEquals(AuthenticationResult.AUTHENTICATED,
                timedAuthenticator.authenticateUser("locked-user", "StrongPassword!123"));

        for (int attempt = 0; attempt < 4; attempt++) {
            assertEquals(AuthenticationResult.INVALID_CREDENTIALS,
                    timedAuthenticator.authenticateUser("locked-user", "wrong-password"));
        }
        assertEquals(AuthenticationResult.ACCOUNT_LOCKED,
                timedAuthenticator.authenticateUser("locked-user", "wrong-password"));
        timedAuthenticator.setPassword("locked-user", "UpdatedPassword!456");
        assertEquals(AuthenticationResult.AUTHENTICATED,
                timedAuthenticator.authenticateUser("locked-user", "UpdatedPassword!456"));
    }

    private static final class MutableClock extends Clock {
        private Instant currentInstant;

        private MutableClock(Instant currentInstant) {
            this.currentInstant = currentInstant;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return currentInstant;
        }

        private void advanceSeconds(long seconds) {
            currentInstant = currentInstant.plusSeconds(seconds);
        }
    }
}
