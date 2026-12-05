import java.io.*;
import java.net.Socket;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;

public class ClientHandler implements Runnable {
    Socket clientSocket;
    String username;
    Vault vault;

    ClientHandler(Socket clientSocket) {
        this.clientSocket = clientSocket;
    }
    
    @Override
    public void run() {
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(clientSocket.getInputStream()));
             DataOutputStream out = new DataOutputStream(new BufferedOutputStream(clientSocket.getOutputStream()))) {
            
            while (true) {
                int op;

                try {
                    // Read the operation code
                    op = in.readInt();
                } catch (IOException e) {
                    break;
                }

                // Handle the operation accordingly
                switch (op) {
                    case 0:
                        handleAuthentication(in, out);
                        break;
                    case 1:
                        handleNewFile(in, out);
                        break;
                    case 2:
                        handleGetFile(in, out);
                        break;
                    case 3:
                        handleDeleteFile(in, out);
                        break;
                    case 4:
                        handleListFiles(in, out);
                        break;
                    case 5:
                        handleCreateUser(in, out);
                        break;
                    case 6:
                        handleStorageUsage(out);
                        break;
                    case 7:
                        handleGetWrappedFileKey(out);
                        break;
                    case 8:
                        handleChangePassword(in, out);
                        break;
                    default:
                        System.err.println("Unknown operation: " + op);
                        handleUnknownOperation(in, out);
                        break;
                }
            }
            
            System.out.println("Client disconnected: " + clientSocket.getInetAddress());
        } catch (IOException e) {
            System.err.println("ClientHandler error: " + e.getMessage());
        }
    }

    void handleAuthentication(DataInputStream in, DataOutputStream out) throws IOException {
        String username = in.readUTF();
        String password = in.readUTF();
        
        Authenticator authenticator = new Authenticator();
        
        AuthenticationResult authentication = authenticator.authenticateUser(username, password);
        if (authentication == AuthenticationResult.ACCOUNT_LOCKED) {
            out.writeInt(ErrorCode.ACCOUNT_LOCKED.getCode());
            out.flush();
            return;
        }
        if (authentication != AuthenticationResult.AUTHENTICATED) {
            out.writeInt(ErrorCode.AUTHENTICATION_FAILED.getCode());
            out.flush();
            return;
        }

        // Store the authenticated username for future operations
        this.username = username;
        
        try {
            // Initialize the user's vault
            this.vault = new Vault(username);
        } catch (IOException e) {
            System.err.println("Error initializing vault for user " + username + ": " + e.getMessage());
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }

        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.flush();
    }
    
    void handleNewFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        try {
            long maxEncryptedSize = AppConfig.maxFileSizeBytes() + FileEncryption.ENVELOPE_OVERHEAD_BYTES;
            vault.receiveFile(in, maxEncryptedSize, AppConfig.maxVaultStorageBytes());
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (StorageQuotaExceededException e) {
            out.writeInt(ErrorCode.STORAGE_QUOTA_EXCEEDED.getCode());
        } catch (FileTooLargeException e) {
            out.writeInt(ErrorCode.FILE_TOO_LARGE.getCode());
        } catch (FileAlreadyExistsException e) {
            out.writeInt(ErrorCode.FILE_ALREADY_EXISTS.getCode());
        } catch (IllegalArgumentException e) {
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        } catch (IOException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    void handleStorageUsage(DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        long usedBytes;
        long quotaBytes;
        try {
            usedBytes = vault.getStorageUsageBytes();
            quotaBytes = AppConfig.maxVaultStorageBytes();
        } catch (IOException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }
        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.writeLong(usedBytes);
        out.writeLong(quotaBytes);
        out.flush();
    }

    void handleGetWrappedFileKey(DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        byte[] wrappedKey = null;
        try {
            wrappedKey = new Authenticator().getWrappedFileKey(username);
            out.writeInt(ErrorCode.SUCCESS.getCode());
            if (wrappedKey == null) {
                out.writeInt(-1);
            } else {
                out.writeInt(wrappedKey.length);
                out.write(wrappedKey);
            }
        } catch (IllegalStateException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } finally {
            if (wrappedKey != null) {
                java.util.Arrays.fill(wrappedKey, (byte) 0);
            }
        }
        out.flush();
    }

    void handleChangePassword(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        String currentPassword = in.readUTF();
        String newPassword = in.readUTF();
        int wrappedKeyLength = in.readInt();
        if (wrappedKeyLength != FileEncryption.WRAPPED_KEY_BYTES) {
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            out.flush();
            throw new IOException("Invalid wrapped file key length");
        }

        byte[] wrappedKey = new byte[wrappedKeyLength];
        in.readFully(wrappedKey);
        try {
            AuthenticationResult result = new Authenticator().changePassword(
                    username, currentPassword, newPassword, wrappedKey);
            if (result == AuthenticationResult.AUTHENTICATED) {
                out.writeInt(ErrorCode.SUCCESS.getCode());
            } else if (result == AuthenticationResult.ACCOUNT_LOCKED) {
                out.writeInt(ErrorCode.ACCOUNT_LOCKED.getCode());
            } else {
                out.writeInt(ErrorCode.AUTHENTICATION_FAILED.getCode());
            }
        } catch (IllegalArgumentException e) {
            out.writeInt(e.getMessage() != null && e.getMessage().startsWith("Weak password")
                    ? ErrorCode.WEAK_PASSWORD.getCode()
                    : ErrorCode.INVALID_OPERATION.getCode());
        } catch (IllegalStateException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } finally {
            java.util.Arrays.fill(wrappedKey, (byte) 0);
        }
        out.flush();
    }

    void handleGetFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        String fileName = in.readUTF();
        java.io.File file = vault.getFilePath(fileName).toFile();
        if (!file.isFile()) {
            out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
            out.flush();
            return;
        }

        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.flush();
        new FileSender(out).send(file);
        out.flush();
    }

    void handleDeleteFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        String fileName = in.readUTF();
        try {
            vault.delete(fileName);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (NoSuchFileException e) {
            out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
        } catch (IOException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    void handleListFiles(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        try {
            java.util.List<String> files = vault.listFiles();
            out.writeInt(ErrorCode.SUCCESS.getCode());
            out.writeInt(files.size());
            for (String fileName : files) {
                out.writeUTF(fileName);
            }
        } catch (IOException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    /**
     * Handles a new-account request.
     *
     * @param in request input stream
     * @param out response output stream
     * @throws IOException if protocol communication fails
     */
    void handleCreateUser(DataInputStream in, DataOutputStream out) throws IOException {
        String username = in.readUTF();
        String password = in.readUTF();
        Authenticator authenticator = new Authenticator();

        try {
            if (!authenticator.isUsernameAvailable(username)) {
                out.writeInt(ErrorCode.USERNAME_EXISTS.getCode());
                out.flush();
                return;
            }

            authenticator.createUser(username, password);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (IllegalArgumentException e) {
            if (e.getMessage() != null && e.getMessage().startsWith("Weak password")) {
                out.writeInt(ErrorCode.WEAK_PASSWORD.getCode());
            } else {
                out.writeInt(ErrorCode.INVALID_USERNAME.getCode());
            }
        } catch (IllegalStateException e) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    void handleUnknownOperation(DataInputStream in, DataOutputStream out) throws IOException {
        out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        out.flush();
    }
}