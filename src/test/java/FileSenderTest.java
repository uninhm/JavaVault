import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

import org.junit.jupiter.api.Test;

class FileSenderTest {
    /**
     * Tests whether FileSender writes the file name and content using the
     * expected wire format: name length, file length, file name, then content.
     */
    @Test
    void testSend() throws Exception {
        // Load a known source file and its exact contents for comparison.
        Path sourcePath = Path.of("src", "test", "resources", "test.txt");
        byte[] expectedContent = Files.readAllBytes(sourcePath);
        File sourceFile = sourcePath.toFile();

        // Capture the bytes written by FileSender without using a network socket.
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        FileSender sender = new FileSender(new DataOutputStream(bytes));
        sender.send(sourceFile);

        // Read the captured data using the same data stream format as the sender.
        DataInputStream input = new DataInputStream(
                new ByteArrayInputStream(bytes.toByteArray())
        );

        // Verify the declared name and file lengths.
        assertEquals(sourceFile.getName().length(), input.readInt());
        assertEquals(expectedContent.length, input.readLong());

        // Verify that the sender transmits the correct file name.
        byte[] nameBytes = input.readNBytes(sourceFile.getName().length());
        assertEquals(sourceFile.getName(), new String(nameBytes));

        // Verify that all file bytes are transmitted unchanged.
        byte[] receivedContent = input.readNBytes(expectedContent.length);
        assertArrayEquals(expectedContent, receivedContent);

        // Verify that SHA-256 is appended after the file content.
        byte[] transmittedChecksum = input.readNBytes(32);
        byte[] expectedChecksum = MessageDigest.getInstance("SHA-256")
                .digest(expectedContent);
        assertArrayEquals(expectedChecksum, transmittedChecksum);
    }
}
