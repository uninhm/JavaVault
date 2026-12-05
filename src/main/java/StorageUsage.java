/** Current stored bytes and the configured storage quota for one account. */
public record StorageUsage(long usedBytes, long quotaBytes) {
    public StorageUsage {
        if (usedBytes < 0 || quotaBytes <= 0) {
            throw new IllegalArgumentException("Storage usage must be non-negative and quota must be positive");
        }
    }

    /** Returns the remaining capacity, never below zero. */
    public long remainingBytes() {
        return Math.max(0, quotaBytes - usedBytes);
    }

    /** Returns the percentage of quota consumed, capped at 100. */
    public int usedPercent() {
        return (int) Math.min(100, usedBytes * 100.0 / quotaBytes);
    }
}
