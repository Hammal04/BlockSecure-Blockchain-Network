# BlockSecure Node.js API — Multi-user Option B

This version uses username/password accounts. Each account is provisioned with its own Fabric CA client identity, and each browser account has its own application signing-key pair. The server opens a Fabric Gateway session using the authenticated account's certificate and private key.

## Security and deployment scope

This is a local-coursework / single-server prototype, not a production identity service. It uses a local JSON account store and a server-side encrypted copy of each user's Fabric enrollment private key. The CA registrar credentials and registrar MSP are also held on the server. Keep the backend bound to localhost, protect the machine and backups, and do not expose this service to the public Internet.

For production, replace the local JSON store with a transactional database, store CA registrar credentials and encryption keys in a managed secrets service/HSM, use a dedicated identity-provisioning service, add account recovery and certificate revocation, HTTPS, stronger rate limiting, monitoring, and a formal key-rotation workflow.

The Fabric CA CLI is used only for registration/enrollment. Transaction submission uses the Fabric Gateway client. Fabric CA Node SDK libraries have been marked deprecated for applications targeting Fabric v2.5+, so this implementation shells out to the supported fabric-ca-client CLI.

## Account and key model

- Signup accepts a username and password (minimum 12 characters).
- The server hashes the password with scrypt and creates a unique random Fabric CA enrollment ID for that account.
- The CA issues a distinct client certificate and key for each account. The browser never receives the CA registrar credential.
- The user's Fabric private key is encrypted in the local account store with AES-256-GCM and BLOCKSECURE_ENCRYPTION_KEY.
- Each browser account generates its own RSA-2048 application signing key. The private JWK is encrypted in the browser using PBKDF2-SHA256 and AES-256-GCM with the user's password. Only the encrypted bundle is backed up in the account store; the server cannot decrypt it. A decrypted session-only copy is kept in sessionStorage for the active tab.
- The browser proves possession of its application private key when registering the public key on the ledger. The Go chaincode binds that key to the account's individual Fabric certificate identity.
- Message plaintext remains in the sender's browser. Fabric stores only digest, signature, receiver account ID, and transaction metadata.
- API message reads are filtered to the authenticated sender identity or authenticated receiver account ID.

The browser's encrypted application-key backup is synchronized to the user's account record after the backend verifies its fingerprint against Fabric. A user can log in from another browser and unlock the same key with the account password. The API stores only the encrypted bundle and cannot decrypt it. If both browser and server backups are lost after registration, the app deliberately refuses to silently generate a replacement; an explicitly authorized key-rotation/recovery process is required.

## Requirements

- Node.js 20 or newer
- Docker and a running Hyperledger Fabric test network with the Org1 CA, peer Gateway and channel running
- fabric-ca-client CLI available at ../../fabric-samples/bin/fabric-ca-client relative to backend, or set FABRIC_CA_CLIENT_BIN to its exact path
- Current BlockSecure message-ledger chaincode deployed with the GetMyIdentity transaction
- OpenSSL for generating local secrets

## Configure

From backend:

~~~bash
cp .env.example .env
~~~

Generate independent random values:

~~~bash
openssl rand -hex 32
openssl rand -base64 32
~~~

Put the first output in BLOCKSECURE_JWT_SECRET and the second in BLOCKSECURE_ENCRYPTION_KEY. Do not reuse either value. If the encryption key is lost, the server cannot decrypt stored user Fabric identities; keep a secure backup.

Check the sample Fabric CA files and CLI:

~~~bash
ls -l ../../fabric-samples/bin/fabric-ca-client
ls -l ../../fabric-samples/test-network/organizations/fabric-ca/org1/tls-cert.pem
~~~

The sample .env.example assumes the Fabric test-network Org1 CA uses https://localhost:7054, CA name ca-org1, bootstrap registrar admin, and affiliation org1.department1. Verify these settings against your local Fabric CA configuration. Never use sample admin credentials outside a disposable local test network.

FABRIC_TLS_CERT_PATH must point to the peer Gateway TLS CA certificate. The app uses the per-account certificate/key instead of the old single static FABRIC_IDENTITY_CERT_PATH and FABRIC_IDENTITY_PRIVATE_KEY_PATH.

## Install and start

~~~bash
npm install
npm test
npm start
~~~

The API listens on http://127.0.0.1:3000.

## Frontend

The static frontend uses the API at http://127.0.0.1:3000 by default. From frontend:

~~~bash
python3 -m http.server 5500
~~~

Open http://localhost:5500. Use Create an account for each distinct user. Each signup provisions a new Fabric CA identity and a separate browser application signing key. Returning users log in with the same username/password and unlock their encrypted browser key.

## API

Public:
- GET /health
- POST /api/auth/register with username and password
- POST /api/auth/login with username and password

Authenticated with Authorization: Bearer token:
- GET /api/auth/me — current application and Fabric identity metadata
- GET /api/users — account directory (no credentials or private keys)
- GET /api/account/signing-key-backup — retrieve the user's opaque password-encrypted app-key backup
- PUT /api/account/signing-key-backup — save a backup only when its public-key fingerprint matches the ledger registration
- POST /api/signing-key/challenge
- POST /api/signing-key
- GET /api/signing-key
- POST /api/messages
- GET /api/messages — only messages sent by or addressed to the authenticated account
- GET /api/messages/:messageId — only sender or recipient may read the record
- GET /api/messages/:messageId/verify?hash=sha256 — only sender or recipient may verify the record

## Chaincode upgrade

This branch adds the read-only GetMyIdentity transaction. If blocksecure is currently committed at version 2.0, sequence 2, deploy the updated source as version 2.1, sequence 3. Do not reset the network or delete the ledger:

~~~bash
cd ~/BlockSecure/fabric-samples/test-network
source scripts/envVar.sh
./network.sh deployCC -ccn blocksecure -ccp ../../BlockSecure-GitHub/blocksecure-chaincode -ccl go -ccv 2.1 -ccs 3
~~~

Adjust the chaincode path if your clone is elsewhere. Confirm the new definition is committed on mychannel before starting the updated backend.

## Local data and backup

The server writes backend/data/users.json and a CA registrar MSP under backend/data/ca-admin-msp/. These are gitignored. The user database contains password hashes, X.509 certificates, and AES-256-GCM-encrypted Fabric private keys. Protect the directory with OS account permissions and make encrypted backups. The encryption key in .env is required to restore encrypted private keys.

The old shared User2@org1.example.com identity and its previously registered application signing key are not deleted or overwritten. New Option B accounts use newly enrolled Fabric identities, so their signing-key registrations are independent of that legacy identity. Existing legacy messages remain on the ledger; they are not migrated.

## Tests

~~~bash
npm test
~~~

Run Go contract tests from blocksecure-chaincode:

~~~bash
go test ./...
go build ./...
~~~
