import java.io.DataInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Path;

class FileReceiver {
    private final DataInputStream in;

    public FileReceiver(DataInputStream in) {
        this.in = in;
    }

    public void receive(Path path) throws IOException {
        try {
            int nameLength = this.in.readInt();
            int fileLength = this.in.readInt();

            byte[] nameBytes = new byte[nameLength];
            this.in.readFully(nameBytes, 0, nameLength);
            String fileName = new String(nameBytes);

            FileOutputStream outputStream = new FileOutputStream(path.resolve(fileName).toFile(), true);
            int packetsReceived = 0;
            int packetCount = (fileLength + 1023) / 1024;
            for (int offset = 0; offset < fileLength; offset += 1024) {
                int packetLength = Math.min(1024, fileLength - offset);
                byte[] filePacket = new byte[packetLength];
                this.in.readFully(filePacket, 0, packetLength);
                outputStream.write(filePacket);
                packetsReceived++;
                System.out.println("Received packet " + packetsReceived + "/" + packetCount);
            }
            outputStream.close();

            // TODO: Implement checksum verification
            /*
             * byte[] checksumBytes = new byte[256];
             * this.in.readFully(checksumBytes, 0, 256);
             * String checksum = new String(checksumBytes);
             * return new FilePacket(fileName, fileContent, checksum);
             */

        } catch (IOException e) {
            System.out.println("Error receiving file packet : " + e);
        }
    }
}
