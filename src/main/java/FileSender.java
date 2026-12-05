import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

class FileSender {
    private final DataOutputStream out;

    public FileSender(DataOutputStream out) {
        this.out = out;
    }

    public void send(File file) throws IOException {
        byte[] name = file.getName().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int fileSize = (int) file.length();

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