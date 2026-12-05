import java.io.IOException;

/** Indicates that an incoming file exceeds the configured vault upload limit. */
class FileTooLargeException extends IOException {
    private final long fileSizeBytes;

    FileTooLargeException(long fileSizeBytes, long maxSizeBytes) {
        super("File exceeds the maximum allowed size of " + maxSizeBytes + " bytes");
        this.fileSizeBytes = fileSizeBytes;
    }

    long fileSizeBytes() {
        return fileSizeBytes;
    }
}
