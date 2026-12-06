import java.io.DataInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.FileAlreadyExistsException;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

class FileReceiver {
    private final DataInputStream in;
    private final long maximumFileSize;

    /** Creates a receiver that reads file packets from the given input stream. */
    public FileReceiver(DataInputStream in) {
        this(in, Long.MAX_VALUE);
    }

    /**
     * Creates a receiver with a maximum accepted file size.
     *
     * @param in input stream containing file packets
     * @param maximumFileSize maximum packet payload size in bytes
     */
    public FileReceiver(DataInputStream in, long maximumFileSize) {
        this.in = in;
        if (maximumFileSize < 0) {
            throw new IllegalArgumentException("Maximum file size must not be negative");
        }
        this.maximumFileSize = maximumFileSize;
    }

    /**
     * Receives a file packet, verifies its SHA-256 checksum, and stores the bytes.
     *
     * @param path directory where the received file is created
     * @return the filename included in the packet
     * @throws IOException if the packet is malformed, incomplete, or fails checksum validation
     * @throws IllegalArgumentException if the filename escapes the destination directory
     */
    public String receive(Path path) throws IOException {
        int nameLength = this.in.readInt();
        long fileLength = this.in.readLong();

        if (nameLength <= 0 || nameLength > 255 || fileLength < 0) {
            throw new IOException("Invalid file packet header");
        }

        byte[] nameBytes = new byte[nameLength];
        this.in.readFully(nameBytes);
        String fileName = new String(nameBytes, java.nio.charset.StandardCharsets.UTF_8);

        Path directory = path.toAbsolutePath().normalize();
        Path target = directory.resolve(fileName).normalize();
        if (!target.getParent().equals(directory) || target.equals(directory)
                || fileName.equals(".") || fileName.equals("..")) {
            discardPayload(fileLength);
            throw new IllegalArgumentException("Invalid file name");
        }
        if (Files.exists(target)) {
            discardPayload(fileLength);
            throw new FileAlreadyExistsException(target.toString());
        }
        if (fileLength > maximumFileSize) {
            discardPayload(fileLength);
            throw new FileTooLargeException(fileLength, maximumFileSize);
        }

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (FileOutputStream outputStream = new FileOutputStream(target.toFile(), false)) {
                byte[] packet = new byte[1024];
                long remaining = fileLength;
                while (remaining > 0) {
                    int packetLength = (int) Math.min(packet.length, remaining);
                    this.in.readFully(packet, 0, packetLength);
                    digest.update(packet, 0, packetLength);
                    outputStream.write(packet, 0, packetLength);
                    remaining -= packetLength;
                }
            }

            byte[] expectedChecksum = new byte[32];
            this.in.readFully(expectedChecksum);
            byte[] actualChecksum = digest.digest();

            if (!java.security.MessageDigest.isEqual(expectedChecksum, actualChecksum)) {
                Files.deleteIfExists(target);
                throw new FileIntegrityException(fileName);
            }
        } catch (NoSuchAlgorithmException exception) {
            Files.deleteIfExists(target);
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        } catch (IOException exception) {
            Files.deleteIfExists(target);
            throw exception;
        }
        return fileName;
    }

    /** Discards one well-formed file packet without writing its contents to disk. */
    static void discardPacket(DataInputStream in, long maximumFileSize) throws IOException {
        int nameLength = in.readInt();
        long fileLength = in.readLong();
        if (nameLength <= 0 || nameLength > 255 || fileLength < 0 || fileLength > maximumFileSize) {
            throw new IOException("Invalid file packet while discarding re-encryption data");
        }
        in.skipNBytes(nameLength);
        in.skipNBytes(fileLength);
        in.skipNBytes(32);
    }

    private void discardPayload(long fileLength) throws IOException {
        this.in.skipNBytes(fileLength);
        this.in.skipNBytes(32);
    }
}
