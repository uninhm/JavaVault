/** Environment-backed runtime configuration for JavaVault. */
final class AppConfig {
    private AppConfig() {
    }

    static String host() {
        return string("JAVAVAULT_HOST", "HOST", "localhost");
    }

    static int port() {
        return integer("JAVAVAULT_PORT", "PORT", 8443);
    }

    static String keystorePath() {
        return string("JAVAVAULT_KEYSTORE_PATH", "KEYSTORE_PATH", "runtime/keys/server.p12");
    }

    static String keystorePassword() {
        return string("JAVAVAULT_KEYSTORE_PASSWORD", "KEYSTORE_PASSWORD", "changeit");
    }

    static String truststorePath() {
        return string("JAVAVAULT_TRUSTSTORE_PATH", "TRUSTSTORE_PATH", "runtime/keys/client_truststore.p12");
    }

    static String truststorePassword() {
        return string("JAVAVAULT_TRUSTSTORE_PASSWORD", "TRUSTSTORE_PASSWORD", "changeit");
    }

    static String databasePath() {
        return string("JAVAVAULT_DATABASE_PATH", "DATABASE_PATH", "runtime/users.db");
    }

    static String vaultsDir() {
        return string("JAVAVAULT_VAULTS_DIR", "VAULTS_DIR", "runtime/vaults");
    }

    private static String string(String primary, String alias, String defaultValue) {
        String value = System.getenv(primary);
        if (value == null) {
            value = System.getenv(alias);
        }
        return value == null || value.isBlank() ? defaultValue : value;
    }

    private static int integer(String primary, String alias, int defaultValue) {
        String value = System.getenv(primary);
        if (value == null) {
            value = System.getenv(alias);
        }
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer setting " + primary + ": " + value, e);
        }
    }
}
