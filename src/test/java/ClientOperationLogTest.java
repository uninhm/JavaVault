import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ClientOperationLogTest {
    @TempDir
    Path tempDirectory;

    @Test
    void appendsSanitizedTabSeparatedRecordsWithoutSensitiveData() throws Exception {
        Path logPath = tempDirectory.resolve("logs/client-operations.log");
        ClientOperationLog.append(logPath, "alice\tadmin", "UPLOAD", "SUCCESS",
                "notes\nconfidential.txt");
        ClientOperationLog.append(logPath, "alice", "DELETE", "SUCCESS", "notes.txt");

        String[] records = Files.readString(logPath).lines().toArray(String[]::new);
        assertEquals(2, records.length);

        String[] firstRecord = records[0].split("\t", -1);
        Instant.parse(firstRecord[0]);
        assertEquals("alice admin", firstRecord[1]);
        assertEquals("UPLOAD", firstRecord[2]);
        assertEquals("SUCCESS", firstRecord[3]);
        assertEquals("notes confidential.txt", firstRecord[4]);
        assertFalse(Files.readString(logPath).contains("password"));
    }
}
