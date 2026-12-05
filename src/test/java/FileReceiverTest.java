import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests for decoding file-transfer packets and writing their contents.
 */
class FileReceiverTest {
    /**
     * Directory created for each test and removed automatically by JUnit.
     */
    @TempDir
    Path tempDirectory;

    /**
     * Verifies that a file smaller than one 1 KB packet is reconstructed
     * correctly, including the transmitted file name and exact contents.
     */
    @Test
    void testReceiveSmallFile() throws IOException {
        byte[] expectedContent = "Hello from the vault".getBytes();
        DataInputStream packet = createPacket("small.txt", expectedContent);

        // Receive directly into the temporary directory rather than a real vault.
        new FileReceiver(packet).receive(tempDirectory);

        assertArrayEquals(
                expectedContent,
                Files.readAllBytes(tempDirectory.resolve("small.txt"))
        );
    }

    /**
     * Verifies that exact 1 KB packet boundaries are handled. This case is
     * important because it must not discard the final packet or write extra bytes.
     */
    @Test
    void testReceiveExactPacketBoundary() throws IOException {
        byte[] expectedContent = new byte[1024];
        for (int i = 0; i < expectedContent.length; i++) {
            expectedContent[i] = (byte) (i % 251);
        }

        DataInputStream packet = createPacket("boundary.bin", expectedContent);

        // Decode the packet and compare every received byte with the original.
        new FileReceiver(packet).receive(tempDirectory);

        assertArrayEquals(
                expectedContent,
                Files.readAllBytes(tempDirectory.resolve("boundary.bin"))
        );
    }

    /**
     * Verifies that a file spanning several packets is reconstructed without
     * losing or duplicating bytes at packet boundaries.
     */
    @Test
    void testReceiveMultiplePackets() throws IOException {
        byte[] expectedContent = new byte[2305];
        for (int i = 0; i < expectedContent.length; i++) {
            expectedContent[i] = (byte) (i * 37);
        }

        DataInputStream packet = createPacket("multiple.bin", expectedContent);

        // All complete packets and the final partial packet must be written.
        new FileReceiver(packet).receive(tempDirectory);

        assertArrayEquals(
                expectedContent,
                Files.readAllBytes(tempDirectory.resolve("multiple.bin"))
        );
    }

    /**
     * Verifies that a mismatched checksum throws an integrity exception.
     */
    @Test
    void testReceiveCorruptChecksum() throws Exception {
        byte[] content = "tampered content".getBytes();
        DataInputStream packet = createPacket("corrupt.txt", content);

        // Replace the final checksum byte with an incorrect value.
        byte[] corruptPacket = packet.readAllBytes();
        corruptPacket[corruptPacket.length - 1] ^= (byte) 0xff;

        DataInputStream corrupt = new DataInputStream(
                new ByteArrayInputStream(corruptPacket));

        assertThrows(FileIntegrityException.class,
                () -> new FileReceiver(corrupt).receive(tempDirectory));
        assertFalse(Files.exists(tempDirectory.resolve("corrupt.txt")));
    }

    @Test
    void rejectsOversizedFileAndConsumesItsPacket() throws Exception {
        DataInputStream packet = createPacket("large.bin", new byte[10]);
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        bytes.write(packet.readAllBytes());
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeInt(0x12345678);
        }

        DataInputStream input = new DataInputStream(new ByteArrayInputStream(bytes.toByteArray()));
        FileTooLargeException exception = assertThrows(FileTooLargeException.class,
                () -> new FileReceiver(input, 5).receive(tempDirectory));

        assertTrue(exception.getMessage().contains("5 bytes"));
        assertEquals(0x12345678, input.readInt());
        assertFalse(Files.exists(tempDirectory.resolve("large.bin")));
    }

    /**
     * Builds an in-memory stream using the same wire format as FileSender:
     * file-name length, file length, file name, and file contents.
     *
     * @param fileName name to include in the packet
     * @param content bytes to include in the packet
     * @return a data input stream containing the complete packet
     * @throws IOException if an in-memory stream cannot be written
     */
    private DataInputStream createPacket(String fileName, byte[] content)
            throws IOException {
        ByteArrayInputStream input;
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();

        try (DataOutputStream output = new DataOutputStream(bytes)) {
            byte[] nameBytes = fileName.getBytes();
            output.writeInt(nameBytes.length);
            output.writeLong(content.length);
            output.write(nameBytes);

            // Write exactly the file bytes, matching FileSender behavior.
            int remaining = content.length;
            for (int offset = 0; offset < content.length; offset += 1024) {
                int packetLength = Math.min(1024, remaining);
                output.write(content, offset, packetLength);
                remaining -= packetLength;
            }

            try {
                output.write(MessageDigest.getInstance("SHA-256").digest(content));
            } catch (java.security.NoSuchAlgorithmException exception) {
                throw new IOException("SHA-256 is unavailable", exception);
            }
        }

        input = new ByteArrayInputStream(bytes.toByteArray());
        return new DataInputStream(input);
    }
}
