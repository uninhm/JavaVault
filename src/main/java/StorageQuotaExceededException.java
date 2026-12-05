import java.io.IOException;

/** Indicates that storing the file would exceed the account's storage quota. */
class StorageQuotaExceededException extends IOException {
    StorageQuotaExceededException(long quotaBytes) {
        super("Account storage quota of " + quotaBytes + " bytes would be exceeded");
    }
}
