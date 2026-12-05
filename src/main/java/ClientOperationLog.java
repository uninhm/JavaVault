import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;

/** Appends server-side audit records for client operations. */
final class ClientOperationLog {
    private static final Object WRITE_LOCK = new Object();

    private ClientOperationLog() {
    }

    /**
     * Records an operation without allowing logging failure to interrupt client requests.
     *
     * @param username account associated with the operation, if known
     * @param operation operation name
     * @param outcome operation result
     * @param details non-sensitive operation metadata
     */
    static void record(String username, String operation, String outcome, String details) {
        try {
            append(Path.of(AppConfig.auditLogPath()), username, operation, outcome, details);
        } catch (IOException | RuntimeException exception) {
            System.err.println("Could not write client operation log: " + exception.getMessage());
        }
    }

    static void append(Path logPath, String username, String operation, String outcome, String details)
            throws IOException {
        Path absolutePath = logPath.toAbsolutePath().normalize();
        Path parent = absolutePath.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        String entry = String.join("\t",
                Instant.now().toString(),
                field(username),
                field(operation),
                field(outcome),
                field(details));
        synchronized (WRITE_LOCK) {
            Files.writeString(absolutePath, entry + System.lineSeparator(), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        }
    }

    private static String field(String value) {
        if (value == null || value.isBlank()) {
            return "-";
        }
        StringBuilder safeValue = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char character = value.charAt(i);
            safeValue.append(Character.isISOControl(character) ? ' ' : character);
        }
        return safeValue.toString();
    }
}
