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
}
