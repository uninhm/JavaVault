import java.io.DataInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

class FileReceiver {
    private final DataInputStream in;

    public FileReceiver(DataInputStream in) {
        this.in = in;
    }

    public void receive(Path path) throws IOException {
        int nameLength = this.in.readInt();
        int fileLength = this.in.readInt();

        if (nameLength <= 0 || nameLength > 255 || fileLength < 0) {
            throw new IOException("Invalid file packet header");
        }

        byte[] nameBytes = new byte[nameLength];
        this.in.readFully(nameBytes);
        String fileName = new String(nameBytes, java.nio.charset.StandardCharsets.UTF_8);

        java.nio.file.Path directory = path.toAbsolutePath().normalize();
        java.nio.file.Path target = directory.resolve(fileName).normalize();
        if (!target.getParent().equals(directory) || target.equals(directory)
                || fileName.equals(".") || fileName.equals("..")) {
            throw new IllegalArgumentException("Invalid file name");
        }
        if (java.nio.file.Files.exists(target)) {
            throw new java.nio.file.FileAlreadyExistsException(target.toString());
        }

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (FileOutputStream outputStream = new FileOutputStream(target.toFile(), false)) {
                byte[] packet = new byte[1024];
                int remaining = fileLength;
                while (remaining > 0) {
                    int packetLength = Math.min(packet.length, remaining);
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
                java.nio.file.Files.deleteIfExists(target);
                throw new FileIntegrityException(fileName);
            }
        } catch (NoSuchAlgorithmException exception) {
            java.nio.file.Files.deleteIfExists(target);
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        } catch (IOException exception) {
            java.nio.file.Files.deleteIfExists(target);
            throw exception;
        }
    }
}
