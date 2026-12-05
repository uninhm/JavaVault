import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class AppConfigTest {
    @Test
    void defaultsMaximumFileSizeToTwoGigabytes() {
        assertEquals(2_000_000_000L, AppConfig.parseMaxFileSizeBytes(null));
    }

    @Test
    void parsesConfiguredMaximumFileSize() {
        assertEquals(1_500_000_000L, AppConfig.parseMaxFileSizeBytes("1500000000"));
    }

    @Test
    void rejectsInvalidMaximumFileSize() {
        assertThrows(IllegalArgumentException.class, () -> AppConfig.parseMaxFileSizeBytes("0"));
        assertThrows(IllegalArgumentException.class, () -> AppConfig.parseMaxFileSizeBytes("not-a-number"));
    }

    @Test
    void defaultsStorageQuotaToFifteenGigabytesAndParsesOverride() {
        assertEquals(15_000_000_000L, AppConfig.parseMaxVaultStorageBytes(null));
        assertEquals(20_000_000_000L, AppConfig.parseMaxVaultStorageBytes("20000000000"));
    }

    @Test
    void rejectsInvalidStorageQuota() {
        assertThrows(IllegalArgumentException.class, () -> AppConfig.parseMaxVaultStorageBytes("0"));
        assertThrows(IllegalArgumentException.class, () -> AppConfig.parseMaxVaultStorageBytes("bad"));
    }

    @Test
    void calculatesStoragePercentageAndRemainingCapacity() {
        StorageUsage usage = new StorageUsage(7_500_000_000L, 15_000_000_000L);

        assertEquals(50, usage.usedPercent());
        assertEquals(7_500_000_000L, usage.remainingBytes());
        assertEquals(100, new StorageUsage(20, 10).usedPercent());
        assertEquals(0, new StorageUsage(20, 10).remainingBytes());
    }
}
