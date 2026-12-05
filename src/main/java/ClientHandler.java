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
            
            if (username != null) {
                ClientOperationLog.record(username, "DISCONNECT", "CLOSED", null);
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
            auditAs(username, "AUTHENTICATE", ErrorCode.ACCOUNT_LOCKED, null);
            out.writeInt(ErrorCode.ACCOUNT_LOCKED.getCode());
            out.flush();
            return;
        }
        if (authentication != AuthenticationResult.AUTHENTICATED) {
            auditAs(username, "AUTHENTICATE", ErrorCode.AUTHENTICATION_FAILED, null);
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
            auditAs(username, "AUTHENTICATE", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }

        audit("AUTHENTICATE", ErrorCode.SUCCESS, null);
        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.flush();
    }
    
    void handleNewFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("UPLOAD", ErrorCode.NOT_AUTHENTICATED, null);
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        try {
            long maxEncryptedSize = AppConfig.maxFileSizeBytes() + FileEncryption.ENVELOPE_OVERHEAD_BYTES;
            String fileName = vault.receiveFile(in, maxEncryptedSize, AppConfig.maxVaultStorageBytes());
            audit("UPLOAD", ErrorCode.SUCCESS, fileName);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (StorageQuotaExceededException e) {
            audit("UPLOAD", ErrorCode.STORAGE_QUOTA_EXCEEDED, null);
            out.writeInt(ErrorCode.STORAGE_QUOTA_EXCEEDED.getCode());
        } catch (FileTooLargeException e) {
            audit("UPLOAD", ErrorCode.FILE_TOO_LARGE, null);
            out.writeInt(ErrorCode.FILE_TOO_LARGE.getCode());
        } catch (FileAlreadyExistsException e) {
            audit("UPLOAD", ErrorCode.FILE_ALREADY_EXISTS, null);
            out.writeInt(ErrorCode.FILE_ALREADY_EXISTS.getCode());
        } catch (IllegalArgumentException e) {
            audit("UPLOAD", ErrorCode.INVALID_OPERATION, null);
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        } catch (IOException e) {
            audit("UPLOAD", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    void handleStorageUsage(DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("STORAGE_USAGE", ErrorCode.NOT_AUTHENTICATED, null);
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
            audit("STORAGE_USAGE", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }
        audit("STORAGE_USAGE", ErrorCode.SUCCESS, "used=" + usedBytes + ";quota=" + quotaBytes);
        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.writeLong(usedBytes);
        out.writeLong(quotaBytes);
        out.flush();
    }

    void handleGetWrappedFileKey(DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("CHANGE_PASSWORD", ErrorCode.NOT_AUTHENTICATED, null);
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
            audit("CHANGE_PASSWORD", ErrorCode.INVALID_OPERATION, null);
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
                audit("CHANGE_PASSWORD", ErrorCode.SUCCESS, null);
                out.writeInt(ErrorCode.SUCCESS.getCode());
            } else if (result == AuthenticationResult.ACCOUNT_LOCKED) {
                audit("CHANGE_PASSWORD", ErrorCode.ACCOUNT_LOCKED, null);
                out.writeInt(ErrorCode.ACCOUNT_LOCKED.getCode());
            } else {
                audit("CHANGE_PASSWORD", ErrorCode.AUTHENTICATION_FAILED, null);
                out.writeInt(ErrorCode.AUTHENTICATION_FAILED.getCode());
            }
        } catch (IllegalArgumentException e) {
            ErrorCode result = e.getMessage() != null && e.getMessage().startsWith("Weak password")
                    ? ErrorCode.WEAK_PASSWORD
                    : ErrorCode.INVALID_OPERATION;
            audit("CHANGE_PASSWORD", result, null);
            out.writeInt(result.getCode());
        } catch (IllegalStateException e) {
            audit("CHANGE_PASSWORD", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } finally {
            java.util.Arrays.fill(wrappedKey, (byte) 0);
        }
        out.flush();
    }

    void handleGetFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("DOWNLOAD", ErrorCode.NOT_AUTHENTICATED, null);
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        String fileName = in.readUTF();
        java.io.File file = vault.getFilePath(fileName).toFile();
        if (!file.isFile()) {
            audit("DOWNLOAD", ErrorCode.FILE_NOT_FOUND, fileName);
            out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
            out.flush();
            return;
        }

        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.flush();
        try {
            new FileSender(out).send(file);
            out.flush();
            audit("DOWNLOAD", ErrorCode.SUCCESS, fileName);
        } catch (IOException e) {
            audit("DOWNLOAD", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
            throw e;
        }
    }

    void handleDeleteFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("DELETE", ErrorCode.NOT_AUTHENTICATED, null);
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        String fileName = in.readUTF();
        try {
            vault.delete(fileName);
            audit("DELETE", ErrorCode.SUCCESS, fileName);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (NoSuchFileException e) {
            audit("DELETE", ErrorCode.FILE_NOT_FOUND, fileName);
            out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
        } catch (IOException e) {
            audit("DELETE", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    void handleListFiles(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("LIST_FILES", ErrorCode.NOT_AUTHENTICATED, null);
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        try {
            java.util.List<String> files = vault.listFiles();
            audit("LIST_FILES", ErrorCode.SUCCESS, "count=" + files.size());
            out.writeInt(ErrorCode.SUCCESS.getCode());
            out.writeInt(files.size());
            for (String fileName : files) {
                out.writeUTF(fileName);
            }
        } catch (IOException e) {
            audit("LIST_FILES", ErrorCode.INTERNAL_SERVER_ERROR, null);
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
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.USERNAME_EXISTS, null);
                out.writeInt(ErrorCode.USERNAME_EXISTS.getCode());
                out.flush();
                return;
            }

            authenticator.createUser(username, password);
            auditAs(username, "CREATE_ACCOUNT", ErrorCode.SUCCESS, null);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (IllegalArgumentException e) {
            if (e.getMessage() != null && e.getMessage().startsWith("Weak password")) {
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.WEAK_PASSWORD, null);
                out.writeInt(ErrorCode.WEAK_PASSWORD.getCode());
            } else {
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.INVALID_USERNAME, null);
                out.writeInt(ErrorCode.INVALID_USERNAME.getCode());
            }
        } catch (IllegalStateException e) {
            auditAs(username, "CREATE_ACCOUNT", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    void handleUnknownOperation(DataInputStream in, DataOutputStream out) throws IOException {
        audit("UNKNOWN_OPERATION", ErrorCode.INVALID_OPERATION, null);
        out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        out.flush();
    }

    private void audit(String operation, ErrorCode outcome, String details) {
        auditAs(username, operation, outcome, details);
    }

    private void auditAs(String account, String operation, ErrorCode outcome, String details) {
        ClientOperationLog.record(account, operation, outcome.name(), details);
    }
}