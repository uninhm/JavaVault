import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

class FileSender {
    private final DataOutputStream out;

    /** Creates a sender that writes file packets to the given output stream. */
    public FileSender(DataOutputStream out) {
        this.out = out;
    }

    /** Sends a file using its local filename as the transfer filename. */
    public void send(File file) throws IOException {
        send(file, file.getName());
    }

    /**
     * Sends a file packet containing the supplied filename, file bytes, and checksum.
     *
     * @param file file whose bytes are sent
     * @param fileName name to include in the packet
     * @throws IOException if the file exceeds protocol limits or cannot be transmitted
     */
    public void send(File file, String fileName) throws IOException {
        byte[] name = fileName.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        long length = file.length();
        if (name.length <= 0 || name.length > 255 || length > Integer.MAX_VALUE) {
            throw new IOException("File exceeds transfer format limits");
        }
        int fileSize = (int) length;
        this.out.writeInt(name.length);
        this.out.writeInt(fileSize);
        this.out.write(name);

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (FileInputStream inputStream = new FileInputStream(file)) {
                byte[] packet = new byte[1024];
                int remaining = fileSize;
                while (remaining > 0) {
                    int packetLength = Math.min(packet.length, remaining);
                    int bytesRead = inputStream.readNBytes(packet, 0, packetLength);
                    if (bytesRead <= 0) {
                        throw new IOException("Unexpected end of file: " + file);
                    }
                    digest.update(packet, 0, bytesRead);
                    this.out.write(packet, 0, bytesRead);
                    remaining -= bytesRead;
                }
            }

            byte[] checksum = digest.digest();
            this.out.write(checksum);
            this.out.flush();
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}