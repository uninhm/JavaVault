import java.io.*;
import java.net.Socket;

import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;

/**
 * Handles one authenticated or unauthenticated client connection.
 *
 * Reads operation codes from the client, dispatches each operation to its
 * handler, and writes the corresponding result to the client response stream.
 */
public class ClientHandler implements Runnable {
    private static final Object FILE_SHARING_LOCK = new Object();

    Socket clientSocket;
    String username;
    Vault vault;
    private String authenticatedMigrationId;

    /**
     * Creates a handler for an accepted client socket.
     *
     * @param clientSocket connected client socket
     */
    ClientHandler(Socket clientSocket) {
        this.clientSocket = clientSocket;
    }
    
    /**
     * Processes client operations until the connection closes or communication fails.
     */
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

                if (op == OperationCode.SHARE_FILE.getCode()) {
                    synchronized (FILE_SHARING_LOCK) {
                        if (username != null && vault != null) {
                            synchronized (vault.operationLock()) {
                                invalidateStaleSession();
                                dispatchOperation(op, in, out);
                            }
                        } else {
                            if (username != null) {
                                invalidateStaleSession();
                            }
                            dispatchOperation(op, in, out);
                        }
                    }
                } else if (username != null && vault != null
                        && op != OperationCode.AUTHENTICATE.getCode()) {
                    synchronized (vault.operationLock()) {
                        invalidateStaleSession();
                        dispatchOperation(op, in, out);
                    }
                } else {
                    if (username != null && op != OperationCode.AUTHENTICATE.getCode()) {
                        invalidateStaleSession();
                    }
                    dispatchOperation(op, in, out);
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

    /**
     * Clears this session if the account's vault migration state has changed.
     *
     * @throws IOException if the migration state cannot be read
     */
    private void invalidateStaleSession() throws IOException {
        if (username == null) {
            return;
        }
        try {
            String currentMigrationId = new Authenticator().getVaultMigrationId(username);
            if (!java.util.Objects.equals(authenticatedMigrationId, currentMigrationId)) {
                username = null;
                vault = null;
                authenticatedMigrationId = null;
            }
        } catch (IllegalStateException exception) {
            throw new IOException("Could not validate the authenticated session", exception);
        }
    }

    /**
     * Dispatches an operation code to the matching request handler.
     *
     * @param operation operation code read from the client
     * @param in request input stream
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
    private void dispatchOperation(int operation, DataInputStream in, DataOutputStream out) throws IOException {
        switch (operation) {
            case 0 -> handleAuthentication(in, out);
            case 1 -> handleNewFile(in, out);
            case 2 -> handleGetFile(in, out);
            case 3 -> handleDeleteFile(in, out);
            case 4 -> handleListFiles(in, out);
            case 5 -> handleCreateUser(in, out);
            case 6 -> handleStorageUsage(out);
            case 7 -> handleGetWrappedFileKey(out);
            case 8 -> handleChangePassword(in, out);
            case 9 -> handleGetPasswordResetQuestion(in, out);
            case 10 -> handlePasswordReset(in, out);
            case 11 -> handleSavePublicKey(in, out);
            case 12 -> handleGetPublicKey(out);
            case 13 -> handleGetUserPublicKey(in, out);
            case 14 -> handleShareFile(in, out);
            case 15 -> handleGetFileWrappedKey(in, out);
            default -> {
                System.err.println("Unknown operation: " + operation);
                handleUnknownOperation(in, out);
            }
        }
    }

    /**
     * Authenticates the client and initializes the corresponding vault.
     *
     * @param in request input stream containing the username and password
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
    void handleAuthentication(DataInputStream in, DataOutputStream out) throws IOException {
        username = null;
        vault = null;
        authenticatedMigrationId = null;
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
            synchronized (this.vault.operationLock()) {
                this.vault.recoverRekeyMigrations(authenticator.getVaultMigrationId(username));
            }
        } catch (IOException e) {
            System.err.println("Error initializing vault for user " + username + ": " + e.getMessage());
            auditAs(username, "AUTHENTICATE", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }

        authenticatedMigrationId = authenticator.getVaultMigrationId(username);
        audit("AUTHENTICATE", ErrorCode.SUCCESS, null);
        out.writeInt(ErrorCode.SUCCESS.getCode());
        out.flush();
    }
    
    /**
     * Receives and stores a new encrypted file for the authenticated account.
     *
     * @param in request input stream containing the file packet
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
    void handleNewFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("UPLOAD", ErrorCode.NOT_AUTHENTICATED, null);
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        int wrappedKeyLength = in.readInt();
        if (wrappedKeyLength != FileEncryption.RSA_WRAPPED_KEY_BYTES) {
            try {
                FileReceiver.discardPacket(in, AppConfig.maxFileSizeBytes()
                        + FileEncryption.ENVELOPE_OVERHEAD_BYTES);
            } catch (IOException ignored) {
            }
            audit("UPLOAD", ErrorCode.INVALID_OPERATION, null);
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            out.flush();
            return;
        }
        byte[] wrappedKey = new byte[wrappedKeyLength];
        in.readFully(wrappedKey);

        try {
            long maxEncryptedSize = AppConfig.maxFileSizeBytes() + FileEncryption.ENVELOPE_OVERHEAD_BYTES;
            String fileName = vault.receiveFile(in, maxEncryptedSize, AppConfig.maxVaultStorageBytes());
            try {
                new Authenticator().saveWrappedFileKey(username, fileName, wrappedKey);
            } catch (IllegalArgumentException | IllegalStateException exception) {
                vault.delete(fileName);
                audit("UPLOAD", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
                out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
                out.flush();
                java.util.Arrays.fill(wrappedKey, (byte) 0);
                return;
            }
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
        } finally {
            java.util.Arrays.fill(wrappedKey, (byte) 0);
        }
        out.flush();
    }

    /**
     * Reports the authenticated account's used vault storage and configured quota.
     *
     * @param out response output stream
     * @throws IOException if writing the protocol response fails
     */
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

    /**
     * Returns the authenticated account's wrapped file-key envelope.
     *
     * @param out response output stream
     * @throws IOException if writing the protocol response fails
     */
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

    /**
     * Changes an authenticated account password and re-encrypts all vault files
     * using the new credential-derived vault key.
     *
     * @param in request input stream containing password and re-encrypted file packets
     * @param out response output stream
     * @throws IOException if protocol communication or re-key transfer validation fails
     */
    void handleChangePassword(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            replyForPasswordChange(out, ErrorCode.NOT_AUTHENTICATED);
            return;
        }
        String currentPassword = in.readUTF();
        String newPassword = in.readUTF();
        Authenticator authenticator = new Authenticator();
        try {
            AuthenticationResult result = authenticator.changePassword(
                    username, currentPassword, newPassword);
            ErrorCode error = result == AuthenticationResult.AUTHENTICATED
                    ? ErrorCode.SUCCESS
                    : result == AuthenticationResult.ACCOUNT_LOCKED
                            ? ErrorCode.ACCOUNT_LOCKED : ErrorCode.AUTHENTICATION_FAILED;
            audit("CHANGE_PASSWORD", error, null);
            replyForPasswordChange(out, error);
        } catch (IllegalArgumentException exception) {
            ErrorCode result = passwordPolicyError(exception);
            audit("CHANGE_PASSWORD", result, null);
            replyForPasswordChange(out, result);
        } catch (IllegalStateException exception) {
            audit("CHANGE_PASSWORD", ErrorCode.INTERNAL_SERVER_ERROR, null);
            replyForPasswordChange(out, ErrorCode.INTERNAL_SERVER_ERROR);
        }
    }

    /**
     * Maps a password-policy exception to the matching client error code.
     *
     * @param exception password validation exception
     * @return matching password or invalid-operation error code
     */
    private static ErrorCode passwordPolicyError(IllegalArgumentException exception) {
        return exception.getMessage() != null && exception.getMessage().startsWith("Weak password")
                ? ErrorCode.WEAK_PASSWORD
                : ErrorCode.INVALID_OPERATION;
    }

    /**
     * Sends a password-change response and flushes the output stream.
     *
     * @param out response output stream
     * @param result password-change result
     * @throws IOException if writing or flushing the response fails
     */
    private static void replyForPasswordChange(DataOutputStream out, ErrorCode result) throws IOException {
        out.writeInt(result.getCode());
        out.flush();
    }

    /**
     * Transfers an existing encrypted file to the authenticated client.
     *
     * @param in request input stream containing the file name
     * @param out response output stream
     * @throws IOException if reading or transferring the protocol data fails
     */
    void handleGetFile(DataInputStream in, DataOutputStream out) throws IOException {
        if (vault == null || username == null) {
            audit("DOWNLOAD", ErrorCode.NOT_AUTHENTICATED, null);
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        String fileName = in.readUTF();
        synchronized (vault.operationLock()) {
            java.io.File file;
            try {
                file = vault.getFilePath(fileName).toFile();
            } catch (IllegalArgumentException exception) {
                audit("DOWNLOAD", ErrorCode.INVALID_OPERATION, fileName);
                out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
                out.flush();
                return;
            }
            if (!file.isFile()) {
                audit("DOWNLOAD", ErrorCode.FILE_NOT_FOUND, fileName);
                out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
                out.flush();
                return;
            }

            byte[] wrappedKey;
            try {
                wrappedKey = new Authenticator().getWrappedFileKey(username, fileName);
            } catch (IllegalStateException exception) {
                audit("DOWNLOAD", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
                out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
                out.flush();
                return;
            }
            out.writeInt(ErrorCode.SUCCESS.getCode());
            out.writeInt(wrappedKey == null ? -1 : wrappedKey.length);
            if (wrappedKey != null) {
                out.write(wrappedKey);
                java.util.Arrays.fill(wrappedKey, (byte) 0);
            }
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
    }

    /**
     * Deletes a named file from the authenticated account's vault.
     *
     * @param in request input stream containing the file name
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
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
            new Authenticator().deleteWrappedFileKey(username, fileName);
            audit("DELETE", ErrorCode.SUCCESS, fileName);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (IllegalArgumentException e) {
            audit("DELETE", ErrorCode.INVALID_OPERATION, fileName);
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        } catch (NoSuchFileException e) {
            audit("DELETE", ErrorCode.FILE_NOT_FOUND, fileName);
            out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
        } catch (IllegalStateException e) {
            audit("DELETE", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } catch (IOException e) {
            audit("DELETE", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    /**
     * Lists the file names stored in the authenticated account's vault.
     *
     * @param in request input stream
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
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
        int firstQuestion = in.readInt();
        String firstAnswer = in.readUTF();
        int secondQuestion = in.readInt();
        String secondAnswer = in.readUTF();
        int publicKeyLength = in.readInt();
        if (publicKeyLength <= 0 || publicKeyLength > 4096) {
            auditAs(username, "CREATE_ACCOUNT", ErrorCode.INVALID_OPERATION, null);
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            out.flush();
            return;
        }
        byte[] publicKey = new byte[publicKeyLength];
        in.readFully(publicKey);
        Authenticator authenticator = new Authenticator();

        try {
            if (!authenticator.isUsernameAvailable(username)) {
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.USERNAME_EXISTS, null);
                out.writeInt(ErrorCode.USERNAME_EXISTS.getCode());
                out.flush();
                return;
            }

            authenticator.createUser(username, password,
                    firstQuestion, firstAnswer, secondQuestion, secondAnswer);
            authenticator.savePublicKey(username, publicKey);
            auditAs(username, "CREATE_ACCOUNT", ErrorCode.SUCCESS, null);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (IllegalArgumentException e) {
            if (e.getMessage() != null && (e.getMessage().startsWith("Weak password")
                    || e.getMessage().startsWith("Password must"))) {
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.WEAK_PASSWORD, null);
                out.writeInt(ErrorCode.WEAK_PASSWORD.getCode());
            } else if (e.getMessage() != null && e.getMessage().startsWith("Username must")) {
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.INVALID_USERNAME, null);
                out.writeInt(ErrorCode.INVALID_USERNAME.getCode());
            } else {
                auditAs(username, "CREATE_ACCOUNT", ErrorCode.INVALID_OPERATION, null);
                out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            }
        } catch (IllegalStateException e) {
            auditAs(username, "CREATE_ACCOUNT", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    /**
     * Returns the configured password-reset security question for an account.
     *
     * @param in request input stream containing the username
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
    void handleGetPasswordResetQuestion(DataInputStream in, DataOutputStream out) throws IOException {
        String username = in.readUTF();
        Authenticator authenticator = new Authenticator();
        try {
            Integer questionId = authenticator.getPasswordResetQuestion(username);
            if (questionId == null) {
                auditAs(username, "PASSWORD_RESET_CHALLENGE", ErrorCode.PASSWORD_RESET_NOT_CONFIGURED, null);
                out.writeInt(ErrorCode.PASSWORD_RESET_NOT_CONFIGURED.getCode());
            } else {
                auditAs(username, "PASSWORD_RESET_CHALLENGE", ErrorCode.SUCCESS, null);
                out.writeInt(ErrorCode.SUCCESS.getCode());
                out.writeInt(questionId);
            }
        } catch (IllegalStateException exception) {
            auditAs(username, "PASSWORD_RESET_CHALLENGE", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    /**
     * Verifies the password-reset answer and resets the account vault through
     * the server-assisted re-encryption protocol.
     *
     * @param in request input stream containing reset credentials and confirmation
     * @param out response output stream
     * @throws IOException if reading or writing the protocol response fails
     */
    void handlePasswordReset(DataInputStream in, DataOutputStream out) throws IOException {
        String resetUsername = in.readUTF();
        int questionId = in.readInt();
        String answer = in.readUTF();
        String newPassword = in.readUTF();
        Authenticator authenticator = new Authenticator();

        AuthenticationResult answerResult;
        try {
            answerResult = authenticator.verifyPasswordResetAnswer(resetUsername, questionId, answer);
        } catch (IllegalStateException exception) {
            auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }
        if (answerResult != AuthenticationResult.AUTHENTICATED) {
            ErrorCode errorCode = answerResult == AuthenticationResult.ACCOUNT_LOCKED
                    ? ErrorCode.ACCOUNT_LOCKED : ErrorCode.AUTHENTICATION_FAILED;
            auditAs(resetUsername, "PASSWORD_RESET", errorCode, null);
            out.writeInt(errorCode.getCode());
            out.flush();
            return;
        }
        try {
            PasswordPolicy.validate(newPassword);
        } catch (IllegalArgumentException exception) {
            auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.WEAK_PASSWORD, null);
            out.writeInt(ErrorCode.WEAK_PASSWORD.getCode());
            out.flush();
            return;
        }

        Vault resetVault;
        try {
            resetVault = new Vault(resetUsername);
            synchronized (resetVault.operationLock()) {
                resetVault.recoverRekeyMigrations(authenticator.getVaultMigrationId(resetUsername));
            }
        } catch (IOException | IllegalStateException exception) {
            auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.INTERNAL_SERVER_ERROR, null);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            out.flush();
            return;
        }

        synchronized (resetVault.operationLock()) {
            try {
                java.util.List<String> files = resetVault.listFiles();
                for (String fileName : files) {
                    java.nio.file.Path file = resetVault.getFilePath(fileName);
                    if (!isSafeResetFile(fileName)
                            || !java.nio.file.Files.isRegularFile(file,
                                    java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                        auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.INVALID_OPERATION, null);
                        out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
                        out.flush();
                        return;
                    }
                }

                out.writeInt(ErrorCode.SUCCESS.getCode());
                out.writeInt(files.size());
                for (String fileName : files) {
                    new FileSender(out).send(resetVault.getFilePath(fileName).toFile(), fileName);
                }
                out.flush();

                if (!in.readBoolean()) {
                    auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.INVALID_OPERATION, "export-not-saved");
                    out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
                    out.flush();
                    return;
                }

                String migrationId = java.util.UUID.randomUUID().toString();
                java.nio.file.Path staging = resetVault.createRekeyStagingDirectory(migrationId);
                AuthenticationResult resetResult;
                try {
                    resetResult = resetVault.clearAfterPasswordReset(staging, migrationId,
                            () -> authenticator.resetPassword(resetUsername, questionId,
                                    answer, newPassword, migrationId));
                } finally {
                    resetVault.discardRekeyStagingDirectory(staging);
                }

                ErrorCode result = resetResult == AuthenticationResult.AUTHENTICATED
                        ? ErrorCode.SUCCESS
                        : resetResult == AuthenticationResult.ACCOUNT_LOCKED
                                ? ErrorCode.ACCOUNT_LOCKED : ErrorCode.AUTHENTICATION_FAILED;
                auditAs(resetUsername, "PASSWORD_RESET", result, null);
                if (result == ErrorCode.SUCCESS) {
                    username = null;
                    vault = null;
                    authenticatedMigrationId = null;
                }
                out.writeInt(result.getCode());
            } catch (IllegalArgumentException exception) {
                auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.INVALID_OPERATION, null);
                out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            } catch (IOException exception) {
                auditAs(resetUsername, "PASSWORD_RESET", ErrorCode.INTERNAL_SERVER_ERROR, null);
                out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
            }
        }
        out.flush();
    }

    /**
     * Checks whether a reset export file name is safe to transfer as a protocol name.
     *
     * @param fileName vault file name to validate
     * @return {@code true} if the name has no unsafe path or control characters
     */
    /** Saves an authenticated user's RSA public key. */
    void handleSavePublicKey(DataInputStream in, DataOutputStream out) throws IOException {
        if (username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }
        int length = in.readInt();
        if (length <= 0 || length > 4096) {
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            out.flush();
            return;
        }
        byte[] publicKey = new byte[length];
        in.readFully(publicKey);
        try {
            new Authenticator().savePublicKey(username, publicKey);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (IllegalArgumentException | IllegalStateException exception) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    /** Returns the authenticated user's RSA public key. */
    void handleGetPublicKey(DataOutputStream out) throws IOException {
        if (username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }
        try {
            byte[] publicKey = new Authenticator().getPublicKey(username);
            out.writeInt(ErrorCode.SUCCESS.getCode());
            out.writeInt(publicKey == null ? -1 : publicKey.length);
            if (publicKey != null) {
                out.write(publicKey);
                java.util.Arrays.fill(publicKey, (byte) 0);
            }
        } catch (IllegalStateException exception) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        }
        out.flush();
    }

    /** Returns the registered RSA public key for another JavaVault user. */
    void handleGetUserPublicKey(DataInputStream in, DataOutputStream out) throws IOException {
        String targetUsername = in.readUTF();
        if (username == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        byte[] publicKey = null;
        try {
            Authenticator authenticator = new Authenticator();
            if (authenticator.isUsernameAvailable(targetUsername)) {
                out.writeInt(ErrorCode.USER_NOT_FOUND.getCode());
            } else {
                publicKey = authenticator.getPublicKey(targetUsername);
                if (publicKey == null) {
                    out.writeInt(ErrorCode.PUBLIC_KEY_NOT_FOUND.getCode());
                } else {
                    out.writeInt(ErrorCode.SUCCESS.getCode());
                    out.writeInt(publicKey.length);
                    out.write(publicKey);
                }
            }
        } catch (IllegalArgumentException exception) {
            out.writeInt(ErrorCode.INVALID_USERNAME.getCode());
        } catch (IllegalStateException exception) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } finally {
            if (publicKey != null) {
                java.util.Arrays.fill(publicKey, (byte) 0);
            }
        }
        out.flush();
    }

    /**
     * Copies the owner's encrypted file into a recipient's vault and stores the
     * recipient-wrapped file key in the recipient's file-key table.
     */
    void handleShareFile(DataInputStream in, DataOutputStream out) throws IOException {
        String fileName = in.readUTF();
        String recipient = in.readUTF();
        int wrappedKeyLength = in.readInt();
        if (wrappedKeyLength != FileEncryption.RSA_WRAPPED_KEY_BYTES) {
            if (wrappedKeyLength > 0 && wrappedKeyLength <= 4096) {
                in.skipNBytes(wrappedKeyLength);
            }
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
            out.flush();
            return;
        }
        byte[] wrappedKey = new byte[wrappedKeyLength];
        in.readFully(wrappedKey);

        try {
            if (username == null || vault == null) {
                out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
                return;
            }
            if (username.equals(recipient)) {
                out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
                return;
            }

            Authenticator authenticator = new Authenticator();
            if (authenticator.isUsernameAvailable(recipient)) {
                out.writeInt(ErrorCode.USER_NOT_FOUND.getCode());
                return;
            }
            byte[] recipientPublicKey = authenticator.getPublicKey(recipient);
            if (recipientPublicKey == null) {
                out.writeInt(ErrorCode.PUBLIC_KEY_NOT_FOUND.getCode());
                return;
            }
            java.util.Arrays.fill(recipientPublicKey, (byte) 0);

            Vault ownerVault = vault;
            if (!ownerVault.getFilePath(fileName).toFile().isFile()) {
                out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
                return;
            }
            Vault recipientVault = new Vault(recipient);
            synchronized (recipientVault.operationLock()) {
                invalidateStaleSession();
                if (username == null || vault == null) {
                    out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
                    return;
                }
                long maximumEncryptedSize = AppConfig.maxFileSizeBytes()
                        + FileEncryption.ENVELOPE_OVERHEAD_BYTES;
                ownerVault.copyFileTo(recipientVault, fileName, maximumEncryptedSize,
                        AppConfig.maxVaultStorageBytes());
                try {
                    authenticator.saveWrappedFileKey(recipient, fileName, wrappedKey);
                } catch (IllegalArgumentException | IllegalStateException exception) {
                    try {
                        recipientVault.delete(fileName);
                    } catch (IOException rollbackFailure) {
                        exception.addSuppressed(rollbackFailure);
                        System.err.println("Could not remove incomplete shared file " + fileName
                                + " from " + recipient + "'s Vault: " + rollbackFailure.getMessage());
                    }
                    throw exception;
                }
            }
            audit("SHARE_FILE", ErrorCode.SUCCESS, recipient + ":" + fileName);
            out.writeInt(ErrorCode.SUCCESS.getCode());
        } catch (java.nio.file.NoSuchFileException exception) {
            audit("SHARE_FILE", ErrorCode.FILE_NOT_FOUND, fileName);
            out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
        } catch (FileTooLargeException exception) {
            audit("SHARE_FILE", ErrorCode.FILE_TOO_LARGE, fileName);
            out.writeInt(ErrorCode.FILE_TOO_LARGE.getCode());
        } catch (StorageQuotaExceededException exception) {
            audit("SHARE_FILE", ErrorCode.STORAGE_QUOTA_EXCEEDED, recipient);
            out.writeInt(ErrorCode.STORAGE_QUOTA_EXCEEDED.getCode());
        } catch (java.nio.file.FileAlreadyExistsException exception) {
            audit("SHARE_FILE", ErrorCode.FILE_ALREADY_EXISTS, fileName);
            out.writeInt(ErrorCode.FILE_ALREADY_EXISTS.getCode());
        } catch (IllegalArgumentException exception) {
            audit("SHARE_FILE", ErrorCode.INVALID_OPERATION, fileName);
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        } catch (IllegalStateException | IOException exception) {
            audit("SHARE_FILE", ErrorCode.INTERNAL_SERVER_ERROR, fileName);
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } finally {
            java.util.Arrays.fill(wrappedKey, (byte) 0);
            out.flush();
        }
    }

    /** Returns an owner's wrapped key for one file to the authenticated owner. */
    void handleGetFileWrappedKey(DataInputStream in, DataOutputStream out) throws IOException {
        String fileName = in.readUTF();
        if (username == null || vault == null) {
            out.writeInt(ErrorCode.NOT_AUTHENTICATED.getCode());
            out.flush();
            return;
        }

        byte[] wrappedKey = null;
        try {
            java.io.File file = vault.getFilePath(fileName).toFile();
            if (!file.isFile()) {
                out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
            } else {
                wrappedKey = new Authenticator().getWrappedFileKey(username, fileName);
                if (wrappedKey == null) {
                    out.writeInt(ErrorCode.FILE_NOT_FOUND.getCode());
                } else {
                    out.writeInt(ErrorCode.SUCCESS.getCode());
                    out.writeInt(wrappedKey.length);
                    out.write(wrappedKey);
                }
            }
        } catch (IllegalArgumentException exception) {
            out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        } catch (IllegalStateException exception) {
            out.writeInt(ErrorCode.INTERNAL_SERVER_ERROR.getCode());
        } finally {
            if (wrappedKey != null) {
                java.util.Arrays.fill(wrappedKey, (byte) 0);
            }
            out.flush();
        }
    }

    private static boolean isSafeResetFile(String fileName) {
        return fileName != null && !fileName.isBlank()
                && !fileName.equals(".") && !fileName.equals("..")
                && fileName.indexOf('/') < 0 && fileName.indexOf('\\') < 0 && fileName.indexOf(':') < 0
                && fileName.chars().noneMatch(Character::isISOControl)
                && fileName.getBytes(java.nio.charset.StandardCharsets.UTF_8).length <= 255;
    }

    /**
     * Returns an invalid-operation response for an unknown operation code.
     *
     * @param in unused request input stream
     * @param out response output stream
     * @throws IOException if writing or flushing the response fails
     */
    void handleUnknownOperation(DataInputStream in, DataOutputStream out) throws IOException {
        audit("UNKNOWN_OPERATION", ErrorCode.INVALID_OPERATION, null);
        out.writeInt(ErrorCode.INVALID_OPERATION.getCode());
        out.flush();
    }

    /**
     * Records an operation for the currently authenticated account.
     *
     * @param operation operation name
     * @param outcome operation outcome
     * @param details optional operation details
     */
    private void audit(String operation, ErrorCode outcome, String details) {
        auditAs(username, operation, outcome, details);
    }

    /**
     * Records an operation for a named account.
     *
     * @param account account name, or {@code null} if unavailable
     * @param operation operation name
     * @param outcome operation outcome
     * @param details optional operation details
     */
    private void auditAs(String account, String operation, ErrorCode outcome, String details) {
        ClientOperationLog.record(account, operation, outcome.name(), details);
    }
}