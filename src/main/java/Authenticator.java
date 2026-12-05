import java.nio.file.Path;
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
    private static final String DEFAULT_DATABASE = AppConfig.databasePath();
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 600_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;

    private final String databaseUrl;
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
        if (databasePath == null || databasePath.isBlank()) {
            throw new IllegalArgumentException("Database path must not be blank");
        }

        this.databaseUrl = "jdbc:sqlite:" + databasePath;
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
        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "UPDATE users SET password_hash = ? WHERE username = ?")) {
            statement.setString(1, passwordHash);
            statement.setString(2, username);

            if (statement.executeUpdate() == 0) {
                throw new IllegalArgumentException("User does not exist: " + username);
            }
        } catch (SQLException e) {
            throw databaseException("Could not update password for '" + username + "'", e);
        }
    }

    /**
     * Checks a username and plaintext password against the stored credential.
     *
     * @param username the account name
     * @param password the plaintext password
     * @return {@code true} when the credentials match
     */
    public boolean checkPassword(String username, String password) {
        if (username == null || password == null) {
            return false;
        }

        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT password_hash FROM users WHERE username = ?")) {
            statement.setString(1, username);

            try (ResultSet result = statement.executeQuery()) {
                if (!result.next()) {
                    return false;
                }

                String storedHash = result.getString("password_hash");
                return storedHash != null && verifyPassword(password, storedHash);
            }
        } catch (SQLException e) {
            throw databaseException("Could not verify credentials", e);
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
                            + "password_hash TEXT"
                            + ")");
        } catch (SQLException e) {
            throw databaseException("Could not initialize the user database", e);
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
