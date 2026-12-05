# JavaVault

JavaVault is a Maven-based Java prototype for storing and retrieving user files through a TLS-protected client/server connection.

The server listens with a TLS 1.3 socket and handles authentication and vault operations. With the default configuration, vault contents are stored in separate directories under `runtime/vaults`, while test credentials and runtime certificates are kept under `runtime/keys/`.

## Features

- TLS 1.3 client/server communication
- PKCS12 server keystore and client truststore
- Endpoint hostname verification
- Per-user vault directories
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

Compile the project:

```bash
mvn compile
```

Run the tests:

```bash
mvn test
```

Run a full Maven build:

```bash
mvn package
```

## TLS setup

The application expects these files:

```text
runtime/keys/server.p12
runtime/keys/server.cer
runtime/keys/client_truststore.p12
```

The server keystore and client truststore both currently use the password `changeit`.

You can recreate the development certificates from the project root:

```bash
$ bash setup_runtime.sh
```

> These are development certificates. Replace them and the credentials with environment-specific secrets before any real deployment. Also, don't use this project for a real deployment xD.

## Run the demo

Compile first, then start the server from the project root:

```bash
mvn compile
java -cp target/classes SSLServer
```

The server listens on `localhost:8443`.

In another terminal, start the demo client:

```bash
java -cp target/classes SSLClient
```

The demo client currently authenticates with:

```text
username: testuser
password: changeit
```

## Wire protocol

The server and client exchange Java `DataInputStream`/`DataOutputStream` values over the TLS socket.

| Operation | Code | Payload |
|---|---:|---|
| Authenticate | 0 | UTF-8 username, UTF-8 password |
| Send file | 1 | Reserved for implementation |
| Get file | 2 | Reserved for implementation |
| Delete file | 3 | Reserved for implementation |
| List files | 4 | Reserved for implementation |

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
| Unknown error | 999 |

## Configuration

Runtime values are currently constants in the Java source:

- Server port: `8443`
- Server host: `localhost`
- TLS protocol: `TLSv1.3`
- Keystore password: `changeit`
- Server keystore: `runtime/keys/server.p12`
- Client truststore: `runtime/keys/client_truststore.p12`
- Vault root: `runtime/vaults`

## Implementation status

Implemented:

- TLS server socket and TLS client socket setup
- TLS 1.3 connection with HTTPS hostname verification
- Per-thread client handling
- Basic authentication handshake
- Vault directory creation and file operations
- File chunk transfer utilities
- JUnit coverage for `Vault` and file transfer classes

Not yet implemented:

- Real credential storage and password verification
- Send, get, delete, and list server/client operations
- Authentication state enforcement on operations
- Database-backed user management
- Checksums and integrity verification
- User-facing command-line interface
- Externalized configuration and production secrets