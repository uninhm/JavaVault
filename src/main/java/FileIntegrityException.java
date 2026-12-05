import java.io.IOException;

/**
 * Indicates that a received file did not match its transmitted SHA-256 checksum.
 */
class FileIntegrityException extends IOException {
    /**
     * Creates an integrity exception for a received file.
     *
     * @param fileName name of the file whose checksum failed
     */
    FileIntegrityException(String fileName) {
        super("File integrity check failed for: " + fileName);
    }
}
