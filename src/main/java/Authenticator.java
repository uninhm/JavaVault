import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Base64;
import java.text.Normalizer;
import java.util.Locale;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Stores user credentials in a SQLite database.
 *
 * <p>Passwords are salted and derived with PBKDF2-SHA256. Only the salt,
 * iteration count, and derived key are saved in the database; plaintext
 * passwords are never written to disk.</p>
 */
class Authenticator {
    private static final int MAX_FAILED_LOGIN_ATTEMPTS = 5;
    private static final long LOCKOUT_DURATION_MILLIS = 5 * 60 * 1000L;
    private static final ConcurrentMap<String, Object> AUTHENTICATION_LOCKS = new ConcurrentHashMap<>();
    private static final String DEFAULT_DATABASE = AppConfig.databasePath();
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 600_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;

    private final String databaseUrl;
    private final Object authenticationLock;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();

    /** Creates an authenticator using the server's default SQLite database. */
    public Authenticator() {
        this(DEFAULT_DATABASE);
    }

    /**
     * Creates an authenticator using the specified SQLite database file.
     *
     * @param databasePath path to the SQLite database
     */
    public Authenticator(Path databasePath) {
        this(databasePath.toString());
    }

    /**
     * Creates an authenticator using the specified SQLite database file.
     *
     * @param databasePath path to the SQLite database
     */
    public Authenticator(String databasePath) {
        this(databasePath, Clock.systemUTC());
    }

    Authenticator(Path databasePath, Clock clock) {
        this(databasePath.toString(), clock);
    }

    private Authenticator(String databasePath, Clock clock) {
        if (databasePath == null || databasePath.isBlank()) {
            throw new IllegalArgumentException("Database path must not be blank");
        }

        this.databaseUrl = "jdbc:sqlite:" + databasePath;
        this.authenticationLock = AUTHENTICATION_LOCKS.computeIfAbsent(databaseUrl, ignored -> new Object());
        this.clock = clock;
        initializeDatabase();
    }

    /** Creates a user without assigning a password. */
    public void createUser(String username) {
        validateUsername(username);

        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "INSERT INTO users(username, password_hash) VALUES (?, NULL)")) {
            statement.setString(1, username);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseException("Could not create user '" + username + "'", e);
        }
    }

    /**
     * Creates a user and assigns an initial password.
     *
     * @param username the account name
     * @param password the plaintext password
     */
    public void createUser(String username, String password) {
        validateUsername(username);
        validatePassword(password);

        String passwordHash = hashPassword(password);
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "INSERT INTO users(username, password_hash) VALUES (?, ?)")) {
            statement.setString(1, username);
            statement.setString(2, passwordHash);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseException("Could not create user '" + username + "'", e);
        }
    }

    /**
     * Creates an account with two distinct security questions and hashed answers.
     *
     * @param username account name
     * @param password initial password
     * @param firstQuestion first question identifier
     * @param firstAnswer answer to the first question
     * @param secondQuestion second question identifier
     * @param secondAnswer answer to the second question
     */
    public void createUser(String username, String password, int firstQuestion, String firstAnswer,
            int secondQuestion, String secondAnswer) {
        validateUsername(username);
        validatePassword(password);
        validateSecurityQuestions(firstQuestion, firstAnswer, secondQuestion, secondAnswer);

        String passwordHash = hashPassword(password);
        String firstAnswerHash = hashPassword(normalizeSecurityAnswer(firstAnswer));
        String secondAnswerHash = hashPassword(normalizeSecurityAnswer(secondAnswer));
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "INSERT INTO users(username, password_hash, security_question_1, "
                             + "security_answer_1_hash, security_question_2, security_answer_2_hash) "
                             + "VALUES (?, ?, ?, ?, ?, ?)")) {
            statement.setString(1, username);
            statement.setString(2, passwordHash);
            statement.setInt(3, firstQuestion);
            statement.setString(4, firstAnswerHash);
            statement.setInt(5, secondQuestion);
            statement.setString(6, secondAnswerHash);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseException("Could not create user '" + username + "'", e);
        }
    }

    /** Returns one of the account's configured questions, or {@code null} if none exist. */
    public Integer getPasswordResetQuestion(String username) {
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT security_question_1, security_question_2 FROM users WHERE username = ?")) {
            statement.setString(1, username);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    return null;
                }
                int first = result.getInt("security_question_1");
                if (result.wasNull()) {
                    return null;
                }
                int second = result.getInt("security_question_2");
                if (result.wasNull()) {
                    return null;
                }
                return secureRandom.nextBoolean() ? first : second;
            }
        } catch (SQLException e) {
            throw databaseException("Could not read password reset questions", e);
        }
    }

    /** Verifies one configured recovery answer and rate-limits consecutive failures. */
    public AuthenticationResult verifyPasswordResetAnswer(String username, int questionId, String answer) {
        synchronized (authenticationLock) {
            return verifyPasswordResetAnswerLocked(username, questionId, answer);
        }
    }

    /**
     * Commits a password reset after the client has received and saved the encrypted Vault export.
     */
    public AuthenticationResult resetPassword(String username, int questionId, String answer,
            String newPassword, String migrationId) {
        if (username == null || answer == null || newPassword == null || migrationId == null) {
            return AuthenticationResult.INVALID_CREDENTIALS;
        }
        try {
            java.util.UUID.fromString(migrationId);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("Invalid vault migration identifier", exception);
        }

        synchronized (authenticationLock) {
            AuthenticationResult answerResult =
                    verifyPasswordResetAnswerLocked(username, questionId, answer);
            if (answerResult != AuthenticationResult.AUTHENTICATED) {
                return answerResult;
            }
            validatePassword(newPassword);

            try (Connection connection = openConnection();
                 PreparedStatement update = connection.prepareStatement(
                         "UPDATE users SET password_hash = ?, file_key_wrap = NULL, "
                                 + "vault_migration_id = ?, failed_login_attempts = 0, locked_until = 0 "
                                 + "WHERE username = ?")) {
                update.setString(1, hashPassword(newPassword));
                update.setString(2, migrationId);
                update.setString(3, username);
                if (update.executeUpdate() == 0) {
                    return AuthenticationResult.INVALID_CREDENTIALS;
                }
                try (PreparedStatement deleteKeys = connection.prepareStatement(
                        "DELETE FROM file_keys WHERE username = ?")) {
                    deleteKeys.setString(1, username);
                    deleteKeys.executeUpdate();
                }
                return AuthenticationResult.AUTHENTICATED;
            } catch (SQLException e) {
                throw databaseException("Could not reset password for '" + username + "'", e);
            }
        }
    }

    private AuthenticationResult verifyPasswordResetAnswerLocked(
            String username, int questionId, String answer) {
        if (username == null || answer == null || answer.isBlank()) {
            return AuthenticationResult.INVALID_CREDENTIALS;
        }
        try (Connection connection = openConnection();
             PreparedStatement select = connection.prepareStatement(
                     "SELECT security_question_1, security_answer_1_hash, security_question_2, "
                             + "security_answer_2_hash, reset_failed_attempts, reset_locked_until "
                             + "FROM users WHERE username = ?")) {
            select.setString(1, username);
            try (ResultSet result = select.executeQuery()) {
                if (!result.next()) {
                    return AuthenticationResult.INVALID_CREDENTIALS;
                }
                long now = clock.millis();
                long lockedUntil = result.getLong("reset_locked_until");
                if (lockedUntil > now) {
                    return AuthenticationResult.ACCOUNT_LOCKED;
                }

                int firstQuestion = result.getInt("security_question_1");
                String firstHash = result.getString("security_answer_1_hash");
                int secondQuestion = result.getInt("security_question_2");
                String secondHash = result.getString("security_answer_2_hash");
                String expectedHash = questionId == firstQuestion ? firstHash
                        : questionId == secondQuestion ? secondHash : null;
                if (expectedHash != null
                        && verifyPassword(normalizeSecurityAnswer(answer), expectedHash)) {
                    resetPasswordResetFailures(connection, username);
                    return AuthenticationResult.AUTHENTICATED;
                }

                int previousFailures = result.getInt("reset_failed_attempts");
                if (lockedUntil != 0 && lockedUntil <= now) {
                    previousFailures = 0;
                }
                int failures = previousFailures + 1;
                long nextLockedUntil = failures >= MAX_FAILED_LOGIN_ATTEMPTS
                        ? now + LOCKOUT_DURATION_MILLIS
                        : 0;
                try (PreparedStatement update = connection.prepareStatement(
                        "UPDATE users SET reset_failed_attempts = ?, reset_locked_until = ? "
                                + "WHERE username = ?")) {
                    update.setInt(1, failures);
                    update.setLong(2, nextLockedUntil);
                    update.setString(3, username);
                    update.executeUpdate();
                }
                return nextLockedUntil == 0
                        ? AuthenticationResult.INVALID_CREDENTIALS
                        : AuthenticationResult.ACCOUNT_LOCKED;
            }
        } catch (SQLException e) {
            throw databaseException("Could not verify password reset answer", e);
        }
    }

    private void resetPasswordResetFailures(Connection connection, String username) throws SQLException {
        try (PreparedStatement update = connection.prepareStatement(
                "UPDATE users SET reset_failed_attempts = 0, reset_locked_until = 0 WHERE username = ?")) {
            update.setString(1, username);
            update.executeUpdate();
        }
    }

    private static void validateSecurityQuestions(int firstQuestion, String firstAnswer,
            int secondQuestion, String secondAnswer) {
        if (!SecurityQuestions.isValidId(firstQuestion)
                || !SecurityQuestions.isValidId(secondQuestion)
                || firstQuestion == secondQuestion
                || firstAnswer == null || firstAnswer.isBlank()
                || secondAnswer == null || secondAnswer.isBlank()) {
            throw new IllegalArgumentException("Choose two different security questions and provide both answers");
        }
    }

    private static String normalizeSecurityAnswer(String answer) {
        return Normalizer.normalize(answer.trim(), Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
    }

    /**
     * Creates a user only if the username is not already present.
     * Existing users keep their current password.
     *
     * @param username the account name
     * @param password the initial plaintext password
     */
    public void createUserIfMissing(String username, String password) {
        validateUsername(username);
        validatePassword(password);

        String passwordHash = hashPassword(password);
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "INSERT OR IGNORE INTO users(username, password_hash) VALUES (?, ?)")) {
            statement.setString(1, username);
            statement.setString(2, passwordHash);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseException("Could not initialize user '" + username + "'", e);
        }
    }

    /**
     * Changes the password for an existing user.
     *
     * @param username the account name
     * @param password the new plaintext password
     * @throws IllegalArgumentException if the user does not exist
     */
    public void setPassword(String username, String password) {
        validateUsername(username);
        validatePassword(password);

        String passwordHash = hashPassword(password);
        synchronized (authenticationLock) {
            try (Connection connection = openConnection();
                 PreparedStatement statement = connection.prepareStatement(
                         "UPDATE users SET password_hash = ?, file_key_wrap = NULL, "
                                 + "failed_login_attempts = 0, locked_until = 0 "
                                 + "WHERE username = ?")) {
                statement.setString(1, passwordHash);
                statement.setString(2, username);

                if (statement.executeUpdate() == 0) {
                    throw new IllegalArgumentException("User does not exist: " + username);
                }
                try (PreparedStatement deleteKeys = connection.prepareStatement(
                        "DELETE FROM file_keys WHERE username = ?")) {
                    deleteKeys.setString(1, username);
                    deleteKeys.executeUpdate();
                }
            } catch (SQLException e) {
                throw databaseException("Could not update password for '" + username + "'", e);
            }
        }
    }

    /** Changes an account password without changing any vault file encryption keys. */
    public AuthenticationResult changePassword(String username, String currentPassword,
            String newPassword) {
        AuthenticationResult authentication = authenticateUser(username, currentPassword);
        if (authentication != AuthenticationResult.AUTHENTICATED) {
            return authentication;
        }
        validatePassword(newPassword);
        synchronized (authenticationLock) {
            String newPasswordHash = hashPassword(newPassword);
            try (Connection connection = openConnection();
                 PreparedStatement update = connection.prepareStatement(
                         "UPDATE users SET password_hash = ?, failed_login_attempts = 0, "
                                 + "locked_until = 0 WHERE username = ?")) {
                update.setString(1, newPasswordHash);
                update.setString(2, username);
                return update.executeUpdate() == 0
                        ? AuthenticationResult.INVALID_CREDENTIALS
                        : AuthenticationResult.AUTHENTICATED;
            } catch (SQLException e) {
                throw databaseException("Could not change password for '" + username + "'", e);
            }
        }
    }

    /** Verifies credentials and password policy before beginning a vault re-encryption. */
    public AuthenticationResult preparePasswordChange(String username, String currentPassword,
            String newPassword) {
        if (username == null || currentPassword == null || newPassword == null) {
            return AuthenticationResult.INVALID_CREDENTIALS;
        }
        AuthenticationResult authentication = authenticateUser(username, currentPassword);
        if (authentication == AuthenticationResult.AUTHENTICATED) {
            validatePassword(newPassword);
        }
        return authentication;
    }

    /**
     * Updates account credentials after all vault files have been re-encrypted and swapped.
     *
     * @param migrationId identifier recorded with the password update for crash recovery
     * @return the credential verification result
     */
    public AuthenticationResult changePassword(String username, String currentPassword,
            String newPassword, String migrationId) {
        return changePassword(username, currentPassword, newPassword, migrationId, null);
    }

    /** Updates credentials and replaces per-file key envelopes atomically. */
    public AuthenticationResult changePassword(String username, String currentPassword,
            String newPassword, String migrationId,
            java.util.Map<String, byte[]> wrappedFileKeys) {
        if (username == null || currentPassword == null || newPassword == null || migrationId == null) {
            return AuthenticationResult.INVALID_CREDENTIALS;
        }
        try {
            java.util.UUID.fromString(migrationId);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("Invalid vault migration identifier", exception);
        }

        synchronized (authenticationLock) {
            AuthenticationResult authentication = authenticateUser(username, currentPassword);
            if (authentication != AuthenticationResult.AUTHENTICATED) {
                return authentication;
            }
            validatePassword(newPassword);

            String newPasswordHash = hashPassword(newPassword);
            try (Connection connection = openConnection();
                 PreparedStatement update = connection.prepareStatement(
                         "UPDATE users SET password_hash = ?, file_key_wrap = NULL, "
                                 + "vault_migration_id = ?, failed_login_attempts = 0, locked_until = 0 "
                                 + "WHERE username = ?")) {
                update.setString(1, newPasswordHash);
                update.setString(2, migrationId);
                update.setString(3, username);
                if (update.executeUpdate() == 0) {
                    return AuthenticationResult.INVALID_CREDENTIALS;
                }
                try (PreparedStatement deleteKeys = connection.prepareStatement(
                        "DELETE FROM file_keys WHERE username = ?")) {
                    deleteKeys.setString(1, username);
                    deleteKeys.executeUpdate();
                }
                if (wrappedFileKeys != null) {
                    try (PreparedStatement insertKey = connection.prepareStatement(
                            "INSERT INTO file_keys(username, filename, wrapped_key) "
                                    + "VALUES (?, ?, ?)")) {
                        for (java.util.Map.Entry<String, byte[]> entry : wrappedFileKeys.entrySet()) {
                            if (entry.getKey() == null || entry.getValue() == null
                                    || entry.getValue().length != FileEncryption.RSA_WRAPPED_KEY_BYTES) {
                                throw new IllegalArgumentException("Invalid wrapped file key");
                            }
                            insertKey.setString(1, username);
                            insertKey.setString(2, entry.getKey());
                            insertKey.setBytes(3, entry.getValue());
                            insertKey.addBatch();
                        }
                        insertKey.executeBatch();
                    }
                }
                return AuthenticationResult.AUTHENTICATED;
            } catch (SQLException e) {
                throw databaseException("Could not change password for '" + username + "'", e);
            }
        }
    }

    /** Returns the last committed vault re-encryption identifier, if any. */
    public String getVaultMigrationId(String username) {
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT vault_migration_id FROM users WHERE username = ?")) {
            statement.setString(1, username);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getString("vault_migration_id") : null;
            }
        } catch (SQLException e) {
            throw databaseException("Could not read the vault migration state", e);
        }
    }

    /** Saves the user's RSA public key in DER-encoded X.509 form. */
    public void savePublicKey(String username, byte[] publicKey) {
        if (username == null || publicKey == null || publicKey.length == 0) {
            throw new IllegalArgumentException("Invalid public key");
        }
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "UPDATE users SET public_key = ? WHERE username = ?")) {
            statement.setBytes(1, publicKey);
            statement.setString(2, username);
            if (statement.executeUpdate() == 0) {
                throw new IllegalArgumentException("User does not exist: " + username);
            }
        } catch (SQLException e) {
            throw databaseException("Could not save the public key", e);
        }
    }

    /** Returns the user's RSA public key in DER-encoded X.509 form, if registered. */
    public byte[] getPublicKey(String username) {
        if (username == null) {
            return null;
        }
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT public_key FROM users WHERE username = ?")) {
            statement.setString(1, username);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getBytes("public_key") : null;
            }
        } catch (SQLException e) {
            throw databaseException("Could not read the public key", e);
        }
    }

    /** Returns the client-encrypted file-key envelope for an account, if present. */
    public byte[] getWrappedFileKey(String username) {
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT file_key_wrap FROM users WHERE username = ?")) {
            statement.setString(1, username);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getBytes("file_key_wrap") : null;
            }
        } catch (SQLException e) {
            throw databaseException("Could not read the wrapped file key", e);
        }
    }

    /**
     * Saves the client-wrapped encryption key for one account file.
     *
     * @param username account name
     * @param filename vault file name
     * @param wrappedFileKey client-generated key envelope
     */
    public void saveWrappedFileKey(String username, String filename, byte[] wrappedFileKey) {
        if (username == null || filename == null || filename.isBlank()
                || wrappedFileKey == null
                || wrappedFileKey.length != FileEncryption.RSA_WRAPPED_KEY_BYTES) {
            throw new IllegalArgumentException("Invalid wrapped file key");
        }
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "INSERT INTO file_keys(username, filename, wrapped_key) VALUES (?, ?, ?) "
                             + "ON CONFLICT(username, filename) DO UPDATE SET wrapped_key = excluded.wrapped_key")) {
            statement.setString(1, username);
            statement.setString(2, filename);
            statement.setBytes(3, wrappedFileKey);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseException("Could not save the wrapped file key", e);
        }
    }

    /** Returns the client-wrapped encryption key for one account file, if present. */
    public byte[] getWrappedFileKey(String username, String filename) {
        if (username == null || filename == null || filename.isBlank()) {
            return null;
        }
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT wrapped_key FROM file_keys WHERE username = ? AND filename = ?")) {
            statement.setString(1, username);
            statement.setString(2, filename);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getBytes("wrapped_key") : null;
            }
        } catch (SQLException e) {
            throw databaseException("Could not read the wrapped file key", e);
        }
    }

    /** Deletes the wrapped encryption key associated with one account file. */
    public void deleteWrappedFileKey(String username, String filename) {
        if (username == null || filename == null) {
            return;
        }
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "DELETE FROM file_keys WHERE username = ? AND filename = ?")) {
            statement.setString(1, username);
            statement.setString(2, filename);
            statement.executeUpdate();
        } catch (SQLException e) {
            throw databaseException("Could not delete the wrapped file key", e);
        }
    }

    /**
     * Checks a username and password while applying the account lockout policy.
     *
     * @param username the account name
     * @param password the plaintext password
     * @return {@code true} when the credentials match
     */
    public boolean checkPassword(String username, String password) {
        return authenticateUser(username, password) == AuthenticationResult.AUTHENTICATED;
    }

    /**
     * Verifies credentials and applies the consecutive-failure account lockout.
     *
     * @param username account name
     * @param password submitted password
     * @return the authentication outcome
     */
    public AuthenticationResult authenticateUser(String username, String password) {
        if (username == null || password == null) {
            return AuthenticationResult.INVALID_CREDENTIALS;
        }

        synchronized (authenticationLock) {
            long now = clock.millis();
            try (Connection connection = openConnection();
                 PreparedStatement statement = connection.prepareStatement(
                         "SELECT password_hash, failed_login_attempts, locked_until "
                                 + "FROM users WHERE username = ?")) {
                statement.setString(1, username);

                try (ResultSet result = statement.executeQuery()) {
                    if (!result.next()) {
                        return AuthenticationResult.INVALID_CREDENTIALS;
                    }

                    String storedHash = result.getString("password_hash");
                    int failedAttempts = result.getInt("failed_login_attempts");
                    long lockedUntil = result.getLong("locked_until");
                    if (lockedUntil > now) {
                        return AuthenticationResult.ACCOUNT_LOCKED;
                    }

                    if (lockedUntil != 0) {
                        resetLoginFailures(connection, username);
                        failedAttempts = 0;
                    }

                    if (storedHash != null && verifyPassword(password, storedHash)) {
                        resetLoginFailures(connection, username);
                        return AuthenticationResult.AUTHENTICATED;
                    }

                    failedAttempts++;
                    long newLockedUntil = failedAttempts >= MAX_FAILED_LOGIN_ATTEMPTS
                            ? now + LOCKOUT_DURATION_MILLIS
                            : 0;
                    updateLoginFailures(connection, username, failedAttempts, newLockedUntil);
                    return newLockedUntil == 0
                            ? AuthenticationResult.INVALID_CREDENTIALS
                            : AuthenticationResult.ACCOUNT_LOCKED;
                }
            } catch (SQLException e) {
                throw databaseException("Could not verify credentials", e);
            }
        }
    }

    private void resetLoginFailures(Connection connection, String username) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE users SET failed_login_attempts = 0, locked_until = 0 WHERE username = ?")) {
            statement.setString(1, username);
            statement.executeUpdate();
        }
    }

    private void updateLoginFailures(Connection connection, String username, int attempts, long lockedUntil)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE username = ?")) {
            statement.setInt(1, attempts);
            statement.setLong(2, lockedUntil);
            statement.setString(3, username);
            statement.executeUpdate();
        }
    }

    /**
     * Checks whether a username can be registered.
     *
     * @param username account name to check
     * @return {@code true} if no account has this name
     */
    public boolean isUsernameAvailable(String username) {
        validateUsername(username);

        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT 1 FROM users WHERE username = ?")) {
            statement.setString(1, username);
            try (ResultSet result = statement.executeQuery()) {
                return !result.next();
            }
        } catch (SQLException e) {
            throw databaseException("Could not check username availability", e);
        }
    }

    private void initializeDatabase() {
        try (Connection connection = openConnection();
             Statement statement = connection.createStatement()) {
            statement.executeUpdate(
                    "CREATE TABLE IF NOT EXISTS users ("
                            + "username TEXT PRIMARY KEY, "
                            + "password_hash TEXT, "
                            + "failed_login_attempts INTEGER NOT NULL DEFAULT 0, "
                            + "locked_until INTEGER NOT NULL DEFAULT 0, "
                            + "file_key_wrap BLOB, "
                            + "security_question_1 INTEGER, "
                            + "security_answer_1_hash TEXT, "
                            + "security_question_2 INTEGER, "
                            + "security_answer_2_hash TEXT, "
                            + "public_key BLOB, "
                            + "reset_failed_attempts INTEGER NOT NULL DEFAULT 0, "
                            + "reset_locked_until INTEGER NOT NULL DEFAULT 0"
                            + ")");
            addColumnIfMissing(connection, "failed_login_attempts",
                    "INTEGER NOT NULL DEFAULT 0");
            addColumnIfMissing(connection, "locked_until",
                    "INTEGER NOT NULL DEFAULT 0");
            addColumnIfMissing(connection, "file_key_wrap", "BLOB");
            addColumnIfMissing(connection, "vault_migration_id", "TEXT");
            addColumnIfMissing(connection, "public_key", "BLOB");
            addColumnIfMissing(connection, "security_question_1", "INTEGER");
            addColumnIfMissing(connection, "security_answer_1_hash", "TEXT");
            addColumnIfMissing(connection, "security_question_2", "INTEGER");
            addColumnIfMissing(connection, "security_answer_2_hash", "TEXT");
            addColumnIfMissing(connection, "reset_failed_attempts", "INTEGER NOT NULL DEFAULT 0");
            addColumnIfMissing(connection, "reset_locked_until", "INTEGER NOT NULL DEFAULT 0");
            statement.executeUpdate(
                    "CREATE TABLE IF NOT EXISTS file_keys ("
                            + "username TEXT NOT NULL, "
                            + "filename TEXT NOT NULL, "
                            + "wrapped_key BLOB NOT NULL, "
                            + "PRIMARY KEY(username, filename), "
                            + "FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE"
                            + ")");
        } catch (SQLException e) {
            throw databaseException("Could not initialize the user database", e);
        }
    }

    private void addColumnIfMissing(Connection connection, String column, String definition)
            throws SQLException {
        boolean found = false;
        try (Statement statement = connection.createStatement();
             ResultSet columns = statement.executeQuery("PRAGMA table_info(users)")) {
            while (columns.next()) {
                if (column.equals(columns.getString("name"))) {
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            try (Statement statement = connection.createStatement()) {
                statement.executeUpdate("ALTER TABLE users ADD COLUMN " + column + " " + definition);
            }
        }
    }

    private Connection openConnection() throws SQLException {
        return DriverManager.getConnection(databaseUrl);
    }

    private String hashPassword(String password) {
        byte[] salt = new byte[SALT_BYTES];
        secureRandom.nextBytes(salt);

        byte[] hash = deriveKey(password, salt);
        return "pbkdf2-sha256$" + ITERATIONS + "$"
                + Base64.getEncoder().encodeToString(salt) + "$"
                + Base64.getEncoder().encodeToString(hash);
    }

    private boolean verifyPassword(String password, String storedHash) {
        try {
            String[] parts = storedHash.split("\\$", -1);
            if (parts.length != 4 || !"pbkdf2-sha256".equals(parts[0])) {
                return false;
            }

            int iterations = Integer.parseInt(parts[1]);
            if (iterations <= 0) {
                return false;
            }

            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expected = Base64.getDecoder().decode(parts[3]);
            byte[] actual = deriveKey(password, salt, iterations, expected.length);

            return MessageDigest.isEqual(expected, actual);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private byte[] deriveKey(String password, byte[] salt) {
        return deriveKey(password, salt, ITERATIONS, HASH_BYTES);
    }

    private byte[] deriveKey(String password, byte[] salt, int iterations, int length) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, length * 8);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("Could not hash password", e);
        } finally {
            spec.clearPassword();
        }
    }

    private void validateUsername(String username) {
        if (username == null || !username.matches("[A-Za-z0-9._-]{3,32}")) {
            throw new IllegalArgumentException(
                    "Username must be 3-32 characters and use only letters, digits, '.', '_', or '-'.");
        }
    }

    private void validatePassword(String password) {
        PasswordPolicy.validate(password);
    }

    private IllegalStateException databaseException(String message, SQLException cause) {
        return new IllegalStateException(message + ": " + cause.getMessage(), cause);
    }
}
