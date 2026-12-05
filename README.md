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

Compile first, then start the server from the project root with Maven so runtime dependencies such as SQLite JDBC are included:

```bash
mvn compile exec:java -Dexec.mainClass=SSLServer
```

If you want to run it directly after compilation, include all Maven runtime dependencies in the classpath:

```bash
mvn dependency:build-classpath -Dmdep.outputFile=target/runtime.classpath
java -cp "target/classes:$(cat target/runtime.classpath)" SSLServer
```

With the default configuration, the server listens on `localhost:8443`. Set `JAVAVAULT_HOST`, `JAVAVAULT_PORT`, and the TLS variables to change the connection settings.

In another terminal, start the demo client with Maven:

```bash
mvn compile exec:java -Dexec.mainClass=SSLClient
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