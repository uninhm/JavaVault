import java.io.DataInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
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
            for (int i=0;i+1024<fileLength; i+= 1024){
                byte[] filePacket = new byte[1024];
                this.in.readFully(filePacket, 0, 1024);
                outputStream.write(filePacket);
                System.out.println("Received packet " + (i/1024 + 1) + "/" + (fileLength/1024 + 1));
            }
            byte[] filePacket = new byte[fileLength % 1024];
            this.in.readFully(filePacket, 0, fileLength % 1024);
            outputStream.write(filePacket);
            System.out.println("Received packet " + (fileLength/1024 + 1) + "/" + (fileLength/1024 + 1));
            outputStream.close();

            // TODO: Implement checksum verification
            /*byte[] checksumBytes = new byte[256];
            this.in.readFully(checksumBytes, 0, 256);
            String checksum = new String(checksumBytes);
            return new FilePacket(fileName, fileContent, checksum);*/

        } catch (IOException e) {
            System.out.println("Error receiving file packet : " + e); 
        }
    }

    public static void main(String[] args) throws IOException {
        ServerSocket server = new ServerSocket(5555);
        System.out.println("Waiting for client connexion...");
		Socket client = server.accept();
        System.out.println("Connexion established");

        DataInputStream in = new DataInputStream(client.getInputStream());
        FileReceiver receiver = new FileReceiver(in);
        receiver.receive(Path.of("src", "test", "resources", "testReceive"));
    }
}

