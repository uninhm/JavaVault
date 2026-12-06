# JavaVault

JavaVault is a Maven-based Java client/server application for storing personal files in a digital vault. Several users can create an account, authenticate, then upload, list, download and delete their files. Files are encrypted on the client before they are sent. The server stores encrypted bytes, file metadata and client-created wrapped file-key envelopes, but never plaintext file keys.

The client and the server communicate over TLS 1.3. The server handles each client in its own thread. A Swing graphical client is provided.

> Project status: academic project (L3 Computer Science, INU Champollion, "Réseaux 3"). It is a prototype, not a production service. See [Security model and limitations](#security-model-and-limitations).

## Features

- TLS 1.3 client/server communication, PKCS12 server keystore and client truststore, endpoint hostname verification
- Account creation with unique usernames and a password policy (12+ characters, upper case, lower case, digit, special character)
- Password storage with salted PBKDF2-HMAC-SHA-256 (600,000 iterations); account lockout for five consecutive failed attempts (5 minutes)
- Operations: upload (`put`), list, download (`get`), delete, and share encrypted files with another account
- Client-side AES-192-GCM encryption before upload, with a random independent key for every file and authenticated decryption after download
- One vault directory per user, with a per-file size limit and a per-account storage quota
- Multi-client server: one thread per connection, with locks per vault, per database and for the log
- Password change that leaves the RSA key pair and wrapped file keys unchanged
- Password recovery with two security questions (see below)
- Export of the encrypted vault to a ZIP archive
- Append-only audit log of operations, without passwords or file contents
- Swing graphical client (background `SwingWorker` tasks, progress bar, storage usage display)
- JUnit 5 test suite

## Requirements

- JDK 17 or newer
- Maven 3.8 or newer
- `keytool` (shipped with the JDK)

If several Java versions are installed, select Java 17+ for the session, for example:

```bash
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
export PATH="$JAVA_HOME/bin:$PATH"
```

The path depends on your system.

## Quick start

Run all commands from the project root.

### 1. Create the development TLS material and build

```bash
bash setup_example_runtime.sh
mvn compile dependency:build-classpath -Dmdep.outputFile=target/runtime.classpath
```

The script creates `runtime/keys/server.p12` (server key pair and self-signed certificate for `CN=localhost`), `runtime/keys/server.cer` and `runtime/keys/client_truststore.p12`. The development store passwords are `changeit`. The script uses plain `mkdir` and `keytool` calls, so delete `runtime/` first if you need to run it again.

On Windows PowerShell, run the script contents in the current session, then return to the project root before building:

```powershell
Invoke-Expression (Get-Content -Raw .\setup_example_runtime.sh)
Set-Location ..\..
mvn compile dependency:build-classpath "-Dmdep.outputFile=target/runtime.classpath"
```

### 2. Start the server (terminal 1)

```bash
java -cp "target/classes:$(cat target/runtime.classpath)" SSLServer
```

It listens on port `8443` by default and keeps running. On Windows, use `;` instead of `:` as the classpath separator.

### 3. Start the graphical client (terminal 2)

```bash
java -cp "target/classes:$(cat target/runtime.classpath)" SSLClientGUI
```

Click **Create Account**, enter a username, a password that satisfies the policy, and choose two different security questions with their answers. Then enter the username and password and click **Connect**.

If the window is too small on a high-DPI display:

```bash
java -Dsun.java2d.uiScale=2 -cp "target/classes:$(cat target/runtime.classpath)" SSLClientGUI
```

### 4. Run the tests

```bash
mvn test
```

By default the tests use the same database and vault directories as a normal run (`runtime/`). To keep test data separate from real data, point them elsewhere:

```bash
JAVAVAULT_DATABASE_PATH=target/test-users.db \
JAVAVAULT_VAULTS_DIR=target/test-vaults \
JAVAVAULT_AUDIT_LOG_PATH=target/test-audit.log \
mvn test
```

The tests exercise client and server in one process over plain sockets; they do not cover the TLS handshake.

## Using the graphical client

| Control | Action |
|---|---|
| **Connect** / **Log Out** | Open the TLS connection and authenticate / close it |
| **Create Account** | Register with username, password and two security questions |
| **Forgot your password ?** | Start the password recovery procedure (log out first) |
| **Upload** | Choose a local file; it is encrypted, then sent |
| **Download** | Download the selected file into a chosen folder and decrypt it |
| **Share** | Copy the selected encrypted file into another user's Vault |
| **Delete** | Delete the selected file after confirmation |
| **Refresh** | Reload the file list and the storage usage |
| **Change Password** | Re-encrypt each file with a new random key and wrap it with the new password-derived account key |
| **Export Data** | Save the encrypted vault files in a ZIP archive |

## Project structure

```text
src/main/java/
├── SSLServer.java                     # Server entry point (TLS 1.3, one thread per client)
├── ClientHandler.java                 # Per-connection request handling and session state
├── Authenticator.java                 # SQLite accounts, wrapped file keys, PBKDF2 hashing, lockout, recovery
├── Vault.java                         # Per-user directory, quota, atomic re-key swap, crash recovery
├── ClientOperationLog.java            # Append-only audit log
├── SSLClient.java                     # Client library (TLS, encryption, one method per operation)
├── SSLClientGUI.java                  # Swing interface
├── FileEncryption.java                # Key derivation, AES-GCM encryption and decryption
├── FileSender.java / FileReceiver.java# File packet transfer with size limits and SHA-256
├── PasswordPolicy.java                # Password rules
├── SecurityQuestions.java             # Fixed list of recovery questions
├── AppConfig.java                     # Environment-based configuration
├── OperationCode.java / ErrorCode.java# Protocol codes
├── Result.java / StorageUsage.java / AuthenticationResult.java
└── FileTooLargeException.java, FileIntegrityException.java, StorageQuotaExceededException.java

src/test/java/                         # JUnit 5 tests
setup_example_runtime.sh               # Creates the development TLS material
runtime/                               # Created at run time (git-ignored)
├── keys/                              # Keystore, certificate, truststore
├── vaults/                            # One directory per user
├── logs/client-operations.log         # Audit log
└── users.db                           # SQLite account database
```

## Wire protocol

Values are written with `DataOutputStream` / `DataInputStream` over the TLS socket. The client sends an `int` operation code followed by the parameters; the server answers with an `int` error code (`0` is success), optionally followed by data. `UTF` below means `writeUTF` / `readUTF`.

| Code | Operation | Request | Response |
|---:|---|---|---|
| 0 | Authenticate | UTF username, UTF password | error code |
| 1 | Send file | `int` wrapped-key length, wrapped key envelope, file packet (encrypted content) | error code |
| 2 | Get file | UTF file name | error code, then `int` wrapped-key length (`-1` if legacy/no key), wrapped key envelope if present, and a file packet if successful |
| 3 | Delete file | UTF file name | error code |
| 4 | List files | none | error code, `int` count, count × UTF name |
| 5 | Create user | UTF username, UTF password, `int` question 1, UTF answer 1, `int` question 2, UTF answer 2, `int` RSA public-key length, DER public key | error code |
| 6 | Get storage usage | none | error code, `long` used bytes, `long` quota bytes |
| 7 | Get wrapped file key | none | error code, `int` length (`-1` if none), key envelope |
| 8 | Change password | UTF current password, UTF new password | error code |
| 9 | Get password reset question | UTF username | error code, then `int` question id if successful |
| 10 | Reset password | UTF username, `int` question id, UTF answer, UTF new password | error code; if successful: `int` file count, file packets; the client replies with a `boolean` (archive saved); the server sends a final error code |
| 11 | Save public key | UTF username, `int` public-key length, DER public key | error code |
| 12 | Get public key | none | error code, `int` length (`-1` if none), DER public key |
| 13 | Get another user's public key | UTF username | error code, then `int` length and DER public key if successful |
| 14 | Share file | UTF file name, UTF recipient username, `int` wrapped-key length, recipient-wrapped file key | error code |
| 15 | Get file wrapped key | UTF file name | error code, `int` length, owner-wrapped file key |

All operations except 0, 5, 9 and 10 answer `NOT_AUTHENTICATED` when the connection has no authenticated session.

A **file packet** is:

```text
int   name length   (1 to 255)
long  content length (64-bit, so files larger than 2 GiB are representable)
byte  name          (UTF-8)
byte  content       (the encrypted file)
byte  SHA-256       (32 bytes, checksum of the content)
```

Error codes:

| Code | Name | Code | Name |
|---:|---|---:|---|
| 0 | Success | 8 | Username already exists |
| 1 | Authentication failed | 9 | Invalid username |
| 2 | File not found | 10 | File too large |
| 3 | File already exists | 11 | Storage quota exceeded |
| 4 | Invalid operation | 12 | Account locked |
| 5 | Internal server error | 13 | Password reset not configured |
| 6 | Not authenticated | 14 | User not found |
| 7 | Weak password | 15 | Public key not found |
| | | 999 | Unknown error |

## Encryption

Files are encrypted by the client with AES-192 in GCM mode (`AES/GCM/NoPadding`) before they are sent. Each file gets a fresh random 96-bit nonce and a 128-bit authentication tag. A stored file is:

```text
"JVAES192" (8 bytes) | nonce (12 bytes) | ciphertext + GCM tag
```

Each account has a randomly generated RSA-2048 public/private key pair. The private key is stored only in the client's local PKCS12 key store under `~/.javavault/keys/` and protected by the account password. It is never sent to the server. The DER-encoded public key is stored in the server's SQLite `users.public_key` column.

Every uploaded file gets a newly generated random AES-192 key and 96-bit nonce. The client encrypts the file with that random key and wraps the AES key with the account RSA public key using `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`. The RSA-wrapped file key is stored in the server's SQLite `file_keys` table, keyed by username and file name. To share, the owner's client unwraps that key locally, wraps it with the recipient's public key, and sends the new envelope to the server. The server copies the encrypted file into the recipient's vault and stores the recipient-wrapped envelope under that user's file key. The server receives neither plaintext file keys nor either user's private key.

On download, the server sends the file ciphertext and its RSA-wrapped file key. The client loads the private key locally and unwraps the file key, then decrypts the file into a temporary file. The temporary file is moved to its final name only after the GCM tag has been verified; modified ciphertext is rejected and leaves no plaintext behind.

Changing or resetting the account password does not require re-encrypting vault files or rewrapping file keys. The RSA key pair remains independent of the password, except that the local private-key file is password-protected. This means a malicious or compromised server cannot derive the user's private key from the account password or unwrap file keys.

### Export

**Export Data** creates a ZIP containing `username.txt`, byte-for-byte copies of the encrypted files under `files/`, and `DECRYPTION_GUIDE.txt`. It contains no password or plaintext/per-file key. The wrapped file-key envelopes are also excluded. The exported files can therefore be used only with the corresponding key-management information, which is not included in the archive.

## Password recovery

When creating an account, the user chooses two different security questions from a fixed list of three and answers them. Answers are normalized (NFKC, lower case) and stored as salted PBKDF2 hashes.

To recover an account, the client asks for one of the two questions (chosen at random). Five consecutive wrong answers lock the recovery procedure for five minutes. After a correct answer:

1. The server sends the encrypted vault files and the client saves them in a local ZIP archive.
2. Only after the client confirms that the archive is saved does the server replace the vault with an empty one and set the new password.

The archive stays encrypted with the password in use **before** the reset. If that password is forgotten, the files cannot be decrypted. Accounts created before security questions existed cannot use this procedure.

## Concurrency

`SSLServer` accepts connections in a loop and starts one `Thread` per client running a `ClientHandler`. A handler owns its session state. Shared resources are protected explicitly:

- vault contents and quota: one lock object per vault directory (`Vault.operationLock()`), so two sessions of one account are serialized and two accounts never block each other
- login and recovery counters: one lock per database in `Authenticator`
- audit log: a single write lock in `ClientOperationLog`
- SQLite: a connection is opened and closed for each operation and never shared between threads

## Configuration

Settings are read from environment variables. Defaults suit local development; override the secrets elsewhere.

| Variable | Default | Used by |
|---|---|---|
| `JAVAVAULT_HOST` | `localhost` | Client |
| `JAVAVAULT_PORT` | `8443` | Client and server |
| `JAVAVAULT_KEYSTORE_PATH` | `runtime/keys/server.p12` | Server |
| `JAVAVAULT_KEYSTORE_PASSWORD` | `changeit` | Server |
| `JAVAVAULT_TRUSTSTORE_PATH` | `runtime/keys/client_truststore.p12` | Client |
| `JAVAVAULT_TRUSTSTORE_PASSWORD` | `changeit` | Client |
| `JAVAVAULT_DATABASE_PATH` | `runtime/users.db` | Server (accounts) |
| `JAVAVAULT_VAULTS_DIR` | `runtime/vaults` | Server (vaults) |
| `JAVAVAULT_AUDIT_LOG_PATH` | `runtime/logs/client-operations.log` | Server (audit log) |
| `JAVAVAULT_MAX_FILE_SIZE_BYTES` | `2000000000` (2 GB) | Client and server |
| `JAVAVAULT_MAX_VAULT_STORAGE_BYTES` | `15000000000` (15 GB) | Server (per-account quota) |

Short aliases without the `JAVAVAULT_` prefix (`HOST`, `PORT`, `KEYSTORE_PASSWORD`, `MAX_FILE_SIZE_BYTES`, `MAX_VAULT_STORAGE_BYTES`, `AUDIT_LOG_PATH`, ...) are also accepted; the `JAVAVAULT_*` variables take precedence.

The file size limit applies to the plaintext. The client rejects larger files before sending, and the server independently rejects oversized packets while receiving. The quota counts the actual bytes stored, including the encryption envelope, and is shown in the GUI.

TLS and hashing parameters are constants in the code, not settings: TLS `TLSv1.3`, PKCS12 stores, PBKDF2 with 600,000 iterations, 16-byte salts, 32-byte hashes (`Authenticator`).

### Audit log

The server appends one tab-separated line per operation: UTC timestamp, account (when known), operation, result and a non-sensitive detail (file name, counters). Control characters are replaced by spaces. Passwords, security answers and file contents are never logged. Follow it with `tail -f runtime/logs/client-operations.log`.

## Security model and limitations

What the design protects against: eavesdropping on the network (TLS with a pinned certificate and hostname check), theft of the server's disk or database (files are ciphertext, file keys are individually wrapped, passwords and recovery answers are hashed), tampering with stored files (GCM tag), and brute-forcing logins (lockout).

What it does not guarantee:

- **The server is trusted with account availability.** The password is sent to the server (inside TLS) for authentication. File keys are instead protected with a client-held RSA private key and the server stores only public-key-wrapped envelopes, so a malicious or compromised server cannot unwrap them from server-side data or from the password alone. A compromised client can still disclose plaintext or private-key operations.
- **File names and sizes are visible** to the server, and the GCM tag does not cover the file name, so a hostile server could swap or roll back files undetected.
- **A weak password weakens local private-key protection**: it protects the client-side PKCS12 key store, but it does not allow the server to unwrap file keys.
- **Password recovery relies on three fixed security questions** and, once completed, empties the server-side vault.
- **Sharing creates an independent encrypted copy** in the recipient's vault, counts against their storage quota, and is not revoked if the owner later deletes their copy.
- **No protection against resource exhaustion**: one thread per connection with no cap or idle timeout, open account creation, and an expensive password hash per login attempt.
- **Development certificates**: the generated certificate is self-signed with the password `changeit`; replace the certificates and the passwords before any real use.

## Known limitations and ideas

- The GUI has no persisted settings (server host and port come from environment variables). A settings dialog could store non-sensitive preferences (host, port, last username, download folder) in a per-user directory such as `~/.config/JavaVaultGUI/`; credentials should never be saved in plain text.
- Add cancellation for uploads and downloads, sorting and filtering of the file list, and reconnect controls.
- Add automated tests for isolation between accounts, for operations without a session, and for the TLS handshake; add GUI tests.
- Add packaging for Linux, macOS and Windows, and configurable log verbosity.
- The operation code is sent as a 4-byte `int` where 2 bytes would suffice.

## License

See [LICENSE](LICENSE).
