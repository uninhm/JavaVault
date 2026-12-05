# JavaVault

## Exact testing instructions

Run these commands from the project root.

### 1. Requirements

Use JDK 17 or newer and Maven 3.8 or newer.

```bash
java -version
mvn -version
```

If the terminal does not use JDK 17, select it for this terminal:

```bash
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-arm64
export PATH="$JAVA_HOME/bin:$PATH"
```

The path may differ on another machine.

### 2. Create the test TLS certificates

```bash
bash setup_example_runtime.sh
mvn compile dependency:build-classpath -Dmdep.outputFile=target/runtime.classpath
```

In Windows PowerShell, run the script from the project root with:

```powershell
Invoke-Expression (Get-Content -Raw .\setup_example_runtime.sh)
mvn compile dependency:build-classpath -Dmdep.outputFile=target/runtime.classpath
```

This creates `runtime/keys/server.p12`, `runtime/keys/server.cer`, and `runtime/keys/client_truststore.p12`. The development TLS and test database passwords are `changeit`.

### 3. Run the server

In terminal 1:

```bash
java -cp "target/classes:$(cat target/runtime.classpath)" SSLServer
```

Leave this terminal running. The server listens on `localhost:8443` by default.

### 4. Run the graphical client

In terminal 2:

```bash
java -cp "target/classes:$(cat target/runtime.classpath)" SSLClientGUI
```

Use **Create Account** to register the first account. Passwords require at least 12 characters, with uppercase, lowercase, digit, and special-character characters. Then enter the new username and password and select **Connect**.

If the GUI appears too small on a high-DPI display:

```bash
java -Dsun.java2d.uiScale=2 -cp "target/classes:$(cat target/runtime.classpath)" SSLClientGUI
```

### 5. Run the automated tests

In terminal 3:

```bash
mvn test
```

Tests currently share the runtime database and vault directories by default. Use separate `JAVAVAULT_DATABASE_PATH` and `JAVAVAULT_VAULTS_DIR` values when test isolation is required.

JavaVault is a Maven-based Java prototype for storing and retrieving user files through a TLS-protected client/server connection.

The server listens with a TLS 1.3 socket and handles authentication and vault operations. With the default configuration, vault contents are stored in separate directories under `runtime/vaults`, while test credentials and runtime certificates are kept under `runtime/keys/`.

## Features

- TLS 1.3 client/server communication
- PKCS12 server keystore and client truststore
- Endpoint hostname verification
- Per-user vault directories
- Account lockout for five consecutive failed password attempts (5-minute lockout)
- Client-side AES-192-GCM encryption before upload and authenticated decryption after download
- Server-side append-only audit log for client account and vault operations
- Add, read, delete, and list file operations in the `Vault` API
- Chunked file sender and receiver utilities
- JUnit tests for vault and file transfer behavior
- Structured operation and error codes

## Requirements

- JDK 17 or newer
- Maven 3.8 or newer
- `keytool` from the JDK

## Project structure

```text
src/main/java/
├── SSLServer.java       # TLS server entry point
├── SSLClient.java       # TLS client entry point
├── ClientHandler.java   # Per-client operation handling
├── Authenticator.java   # Authentication interface/prototype
├── Vault.java           # User vault file operations
├── FileSender.java      # Chunked file upload utility
├── FileReceiver.java    # Chunked file download utility
├── OperationCode.java   # Protocol operation codes
├── ErrorCode.java       # Protocol error codes
└── Result.java          # Operation result wrapper

src/test/java/            # JUnit tests
runtime/
├── keys/                 # Server keystore and client truststore
└── vaults/               # Per-user vault directories
```

## Build and test

For setup, server, GUI, and test commands, use **Exact testing instructions** at the top of this README.

## TLS setup details

The setup script generates the development TLS files under `runtime/keys/`:

```text
runtime/keys/server.p12
runtime/keys/server.cer
runtime/keys/client_truststore.p12
```

These are development certificates. Replace them and the configured passwords before any real deployment.

## Wire protocol

The server and client exchange Java `DataInputStream`/`DataOutputStream` values over the TLS socket.

| Operation | Code | Payload |
|---|---:|---|
| Authenticate | 0 | UTF-8 username, UTF-8 password |
| Send file | 1 | File name and AES-encrypted file packet |
| Get file | 2 | UTF-8 file name; response includes an AES-encrypted file packet |
| Delete file | 3 | Reserved for implementation |
| List files | 4 | Reserved for implementation |
| Create user | 5 | UTF-8 username, UTF-8 password |
| Get storage usage | 6 | Returns used bytes and account quota |
| Get wrapped file key | 7 | Returns the account's encrypted vault key |
| Change password | 8 | Current/new password and client-wrapped vault key |

Responses use integer values from `ErrorCode`:

| Result | Code |
|---|---:|
| Success | 0 |
| Authentication failed | 1 |
| File not found | 2 |
| File already exists | 3 |
| Invalid operation | 4 |
| Internal server error | 5 |
| Not authenticated | 6 |
| Weak password | 7 |
| Username already exists | 8 |
| Invalid username | 9 |
| File too large | 10 |
| Storage quota exceeded | 11 |
| Account locked | 12 |
| Unknown error | 999 |

File packets encode their payload length as a 64-bit integer so files larger than 2 GiB can be represented.

### File encryption

Files are encrypted by the client with AES-192 in GCM mode before they are sent. A fresh random 96-bit nonce is generated for each file, and the GCM authentication tag detects tampering. The server stores and returns the encrypted bytes without access to the encryption key.

The initial AES file key is derived locally from the account username and password using PBKDF2-HMAC-SHA-256 (600,000 iterations). When the user changes their password, the client encrypts that existing file key with a key derived from the new password and stores only the encrypted envelope on the server. On later logins, the client unwraps the same file key locally, so existing vault files remain available and the server never receives the key in plaintext. Password changes require the current password; forgotten-password recovery is not provided. Files stored in plaintext before encryption was introduced must still be downloaded and re-uploaded to be encrypted.

## Configuration

Runtime settings are read from environment variables. Defaults are provided for local development, but secrets should be overridden outside development.

| Variable | Default | Used by |
|---|---|---|
| `JAVAVAULT_HOST` | `localhost` | Client |
| `JAVAVAULT_PORT` | `8443` | Client and server |
| `JAVAVAULT_KEYSTORE_PATH` | `runtime/keys/server.p12` | Server |
| `JAVAVAULT_KEYSTORE_PASSWORD` | `changeit` | Server |
| `JAVAVAULT_TRUSTSTORE_PATH` | `runtime/keys/client_truststore.p12` | Client |
| `JAVAVAULT_TRUSTSTORE_PASSWORD` | `changeit` | Client |
| `JAVAVAULT_DATABASE_PATH` | `runtime/users.db` | Authenticator |
| `JAVAVAULT_VAULTS_DIR` | `runtime/vaults` | Vault |
| `JAVAVAULT_AUDIT_LOG_PATH` | `runtime/logs/client-operations.log` | Server audit log |
| `JAVAVAULT_MAX_FILE_SIZE_BYTES` | `2000000000` (2 GB) | Client and server upload limit |
| `JAVAVAULT_MAX_VAULT_STORAGE_BYTES` | `15000000000` (15 GB) | Per-account vault storage quota |

`MAX_FILE_SIZE_BYTES` is also accepted as an alias. Uploads larger than the configured maximum are rejected by the client before transfer and independently by the server while receiving files.

`MAX_VAULT_STORAGE_BYTES` is accepted as an alias for the storage quota. The server counts actual stored bytes, including encryption metadata, and rejects uploads that exceed the account quota. The Vault page displays used storage, percentage, and remaining storage, updating after uploads and deletions.

The server appends one tab-separated audit record per client operation. Each record contains a UTC timestamp, account (when known), operation, result, and non-sensitive details such as a filename or storage totals. Passwords and file contents are never logged. The default file is `runtime/logs/client-operations.log`; set `JAVAVAULT_AUDIT_LOG_PATH` (or `AUDIT_LOG_PATH`) to store it elsewhere. Read the log from the server with `tail -f runtime/logs/client-operations.log`.

TLS and store algorithm parameters are implementation constants and are not environment settings:

- TLS protocol: `TLSv1.3`
- Server keystore type: `PKCS12`
- Client truststore type: `PKCS12`

Password hashing parameters are implementation constants in `Authenticator.java`:

- Algorithm: `PBKDF2WithHmacSHA256`
- Iterations: `600000`
- Salt size: `16` bytes
- Hash size: `32` bytes

Short aliases such as `HOST`, `PORT`, and `KEYSTORE_PASSWORD` are also accepted for compatibility. The `JAVAVAULT_*` variables take precedence.

### GUI settings

The Swing client could store its configuration in a user-specific directory, such as `~/.config/JavaVaultGUI/`, instead of requiring environment variables or rebuilding the application to change connection details.

Suggested settings include:

- Server host name or IP address
- Server port
- Last successfully used username
- Preferred download directory
- Window size and position
- TLS trust-store and password locations
- Whether to remember non-sensitive preferences between launches

A Settings menu could open a dialog for editing the server host and port, with validation and a save/reset-to-defaults action. Saved settings could be loaded at startup and used by `SSLClient`; environment variables should continue to override or serve as defaults for headless and deployment use.

Credentials and passwords should not be stored in the settings file. If the GUI ever offers credential persistence, it should use an operating-system secure credential store rather than plain text.

### Additional improvements (known limitations)

- Replace prototype demo credentials with proper account creation and management
- Improve TLS certificate setup and certificate-validation errors
- Add file progress indicators and cancellation for uploads and downloads
- Improve list, sorting, filtering, and refresh behavior
- Add reconnect and disconnect controls
- Confirm destructive operations consistently and show operation history
- Add automated GUI tests and improve integration-test isolation
- Keep test vaults isolated from real runtime files
- Add packaging for Linux, macOS, and Windows
- Add logging with configurable verbosity
- Improve protocol security, authentication, and authorization checks
- Add documentation for each settings file and environment-variable precedence
- Tests currently use the same runtime database and vault directories as normal application runs (`JAVAVAULT_DATABASE_PATH` and `JAVAVAULT_VAULTS_DIR`), so test data or credentials may affect real runtime data. Use separate environment variables or temporary directories before running tests in the future.
- The operation number is sent as an integer (4 bytes) when 2 would suffice.