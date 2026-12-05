import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.function.IntConsumer;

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
        send(file, fileName, progress -> { });
    }

    /**
     * Sends a file packet and reports the percentage of file bytes written.
     *
     * @param file file whose bytes are sent
     * @param fileName name to include in the packet
     * @param progress callback receiving values from 0 to 100
     * @throws IOException if the file exceeds protocol limits or cannot be transmitted
     */
    public void send(File file, String fileName, IntConsumer progress) throws IOException {
        byte[] name = fileName.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        long length = file.length();
        if (name.length <= 0 || name.length > 255) {
            throw new IOException("File exceeds transfer format limits");
        }
        this.out.writeInt(name.length);
        this.out.writeLong(length);
        this.out.write(name);

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (FileInputStream inputStream = new FileInputStream(file)) {
                byte[] packet = new byte[1024];
                long remaining = length;
                long sent = 0;
                progress.accept(0);
                while (remaining > 0) {
                    int packetLength = (int) Math.min(packet.length, remaining);
                    int bytesRead = inputStream.readNBytes(packet, 0, packetLength);
                    if (bytesRead <= 0) {
                        throw new IOException("Unexpected end of file: " + file);
                    }
                    digest.update(packet, 0, bytesRead);
                    this.out.write(packet, 0, bytesRead);
                    remaining -= bytesRead;
                    sent += bytesRead;
                    progress.accept(length == 0 ? 100 : (int) (sent * 100 / length));
                }
            }

            byte[] checksum = digest.digest();
            this.out.write(checksum);
            this.out.flush();
            progress.accept(100);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}