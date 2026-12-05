import java.io.IOException;

/** Indicates that an incoming file exceeds the configured vault upload limit. */
class FileTooLargeException extends IOException {
    FileTooLargeException(long maxSizeBytes) {
        super("File exceeds the maximum allowed size of " + maxSizeBytes + " bytes");
    }
}
