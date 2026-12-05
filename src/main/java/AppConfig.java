/** Environment-backed runtime configuration for JavaVault. */
final class AppConfig {
    private static final long DEFAULT_MAX_FILE_SIZE_BYTES = 2_000_000_000L;
    private static final long DEFAULT_MAX_VAULT_STORAGE_BYTES = 15_000_000_000L;
    private static final long MAX_FILE_SIZE_LIMIT = Long.MAX_VALUE - FileEncryption.ENVELOPE_OVERHEAD_BYTES;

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

    static String auditLogPath() {
        return string("JAVAVAULT_AUDIT_LOG_PATH", "AUDIT_LOG_PATH",
                "runtime/logs/client-operations.log");
    }

    /** Returns the configured maximum plaintext upload size, defaulting to 2 GB. */
    static long maxFileSizeBytes() {
        return parseMaxFileSizeBytes(string(
                "JAVAVAULT_MAX_FILE_SIZE_BYTES", "MAX_FILE_SIZE_BYTES", null));
    }

    static long parseMaxFileSizeBytes(String value) {
        if (value == null || value.isBlank()) {
            return DEFAULT_MAX_FILE_SIZE_BYTES;
        }
        try {
            long maxFileSize = Long.parseLong(value.trim());
            if (maxFileSize <= 0 || maxFileSize > MAX_FILE_SIZE_LIMIT) {
                throw new IllegalArgumentException(
                        "File size limit must be positive and leave room for encryption overhead");
            }
            return maxFileSize;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid long setting JAVAVAULT_MAX_FILE_SIZE_BYTES: " + value, e);
        }
    }

    /** Returns the configured per-account storage quota, defaulting to 15 GB. */
    static long maxVaultStorageBytes() {
        return parseMaxVaultStorageBytes(string(
                "JAVAVAULT_MAX_VAULT_STORAGE_BYTES", "MAX_VAULT_STORAGE_BYTES", null));
    }

    static long parseMaxVaultStorageBytes(String value) {
        if (value == null || value.isBlank()) {
            return DEFAULT_MAX_VAULT_STORAGE_BYTES;
        }
        try {
            long quota = Long.parseLong(value.trim());
            if (quota <= 0) {
                throw new IllegalArgumentException("Vault storage quota must be positive");
            }
            return quota;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid long setting JAVAVAULT_MAX_VAULT_STORAGE_BYTES: " + value, e);
        }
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
