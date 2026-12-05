#!/usr/bin/env bash
set -euo pipefail

KEYSTORE_PATH="${JAVAVAULT_KEYSTORE_PATH:-runtime/keys/server.p12}"
TRUSTSTORE_PATH="${JAVAVAULT_TRUSTSTORE_PATH:-runtime/keys/client_truststore.p12}"
KEYSTORE_PASSWORD="${JAVAVAULT_KEYSTORE_PASSWORD:-changeit}"
TRUSTSTORE_PASSWORD="${JAVAVAULT_TRUSTSTORE_PASSWORD:-$KEYSTORE_PASSWORD}"

mkdir -p "$(dirname "$KEYSTORE_PATH")" "$(dirname "$TRUSTSTORE_PATH")"

# Generate the server's private key and self-signed certificate in a PKCS12 keystore.
keytool -genkeypair -alias serverkey -keyalg RSA -keysize 2048 \
  -storetype PKCS12 -keystore "$KEYSTORE_PATH" -validity 365 \
  -storepass "$KEYSTORE_PASSWORD" -dname "CN=localhost, OU=Dev, O=Example, L=City, S=State, C=US"

CERT_PATH="$(dirname "$KEYSTORE_PATH")/server.cer"

# Export the public certificate from the keystore.
keytool -exportcert -alias serverkey -keystore "$KEYSTORE_PATH" \
  -storepass "$KEYSTORE_PASSWORD" -file "$CERT_PATH"

# Import the public certificate into a truststore for the client.
keytool -importcert -alias serverkey -file "$CERT_PATH" \
  -storetype PKCS12 -keystore "$TRUSTSTORE_PATH" \
  -storepass "$TRUSTSTORE_PASSWORD" -noprompt
