# BlockSecure — Blockchain-Based Secure Data Communication Network

**Course:** EE-347 Computer Networks  
**Group:** 13  
**Blockchain:** Hyperledger Fabric  
**Chaincode:** Go  
**Backend:** Node.js REST API using Fabric Gateway  
**Frontend:** HTML, CSS and JavaScript

## Project overview

BlockSecure is a permissioned-blockchain application for recording and validating secure-message integrity metadata. The ledger stores message hashes, the authenticated sender identity, receiver account ID, a digital signature, and transaction metadata. Message plaintext and private keys are kept off-chain.

## Option B: per-user accounts and Fabric identities

The application uses username/password accounts. Each registered account is independently enrolled with the Org1 Fabric CA and receives its own X.509 client identity. The Node.js API authenticates the account, loads that account's encrypted Fabric enrollment credential, and opens a Gateway session using that specific certificate and private key.

Each browser account also receives its own RSA-2048 application signing-key pair. The private JWK is encrypted in browser local storage using PBKDF2-SHA256 and AES-256-GCM. The app public key is registered on the ledger with a proof-of-possession challenge bound to that account's Fabric identity. The chaincode continues to reject duplicate registrations for the same Fabric identity.

This replaces the old single-identity architecture, in which every browser shared the one Fabric certificate configured in .env and therefore collided on the same signing-key state key.

## Architecture

1. A user creates an account with a username and password.
2. The backend uses the Org1 Fabric CA registrar to register and enroll a unique client identity for that account.
3. The backend encrypts the user's Fabric private key at rest and stores the account record locally. The registrar credential remains server-side.
4. The browser generates a unique RSA application key pair for that account and encrypts its private JWK with the account password.
5. The browser proves possession of its application private key. The chaincode binds the public key to that account's authenticated Fabric identity.
6. The browser encrypts message content with AES-256-GCM, wraps the AES key for the sender and recipient using separate RSA-OAEP-256 message-encryption public keys, and signs the plaintext with the account's application signing key.
7. The backend stores only the encrypted delivery envelope off-chain and submits the plaintext SHA-256 digest and signature metadata through that user's Fabric Gateway session.
8. The chaincode derives the sender from the transaction certificate, verifies the signature using the registered application public key, and stores the immutable message-integrity metadata. The sender and recipient decrypt the off-chain ciphertext in their own browsers.

## Smart contract transactions

| Function | Purpose |
|---|---|
| GetMyIdentity | Return the authenticated caller's Fabric ID and MSP ID |
| GetSigningKeyChallenge | Create a proof-of-possession challenge bound to the caller's Fabric identity |
| RegisterSigningKey | Verify key ownership and bind one app public key to the caller's Fabric identity |
| GetSigningKey | Read the key registered to the caller |
| RecordMessage | Verify the registered key signature and store message metadata |
| ReadMessage | Read a message record by ID |
| MessageExists | Check whether a message ID is already recorded |
| VerifyMessageHash | Compare a supplied SHA-256 digest with the ledger record |
| GetAllMessages | Return message records for backend-side account filtering |
| GetMessagesBySender | List records for a Fabric client identity |
| GetMessagesByReceiver | List records for a receiver identifier |

Supported application-signature algorithms are ECDSA-SHA256, RSA-PSS-SHA256, RSA-PKCS1V15-SHA256, and ED25519. The browser UI currently uses RSA-PKCS1v1.5 with SHA-256. The chaincode requires proof of possession during key registration and verifies message signatures before writing message metadata.

## Security and deployment scope

The current Option B backend is a single-server local-coursework prototype. It uses a local JSON account store and keeps each user's Fabric enrollment private key encrypted at rest with AES-256-GCM. The server holds the Fabric CA registrar credential and registrar MSP. Do not expose this configuration publicly or use the sample CA administrator credential in production.

For production, use a transactional database, managed secrets/KMS or HSM for key encryption and CA administration, a dedicated identity provisioning service, HTTPS, robust rate limiting, account recovery, certificate revocation, key rotation, and external audit logging. The Fabric CA CLI is used for identity provisioning; transaction operations use the Fabric Gateway Node client.

The user's browser application signing private key and separate message-encryption private key are persisted only as password-encrypted blobs, synchronized as opaque ciphertext to the user's account record. The backend cannot decrypt either backup. A temporary decrypted copy is held in session storage for the active tab and cleared when the tab closes. Message content is encrypted in the browser with AES-256-GCM; the AES key is wrapped for both sender and recipient using RSA-OAEP-256. The backend stores the encrypted envelope off-chain while Fabric stores only its digest and signature proof. If both browser and server-side encrypted backups are lost, the existing on-chain key cannot be reconstructed from its public key; an authorized recovery/rotation process is required.

## Repository structure

~~~text
BlockSecure-Blockchain-Network/
├── README.md
├── blocksecure-chaincode/
│   └── chaincode/
│       ├── smartcontract.go
│       ├── smartcontract_test.go
│       └── mocks/
├── backend/
│   ├── .env.example
│   ├── package.json
│   ├── server.js
│   ├── README.md
│   └── src/
│       ├── fabric.js
│       ├── fabric-ca.js
│       ├── message-store.js
│       ├── security.js
│       ├── user-store.js
│       ├── validation.js
│       └── validation.test.js
└── frontend/
    ├── index.html
    ├── login.html
    ├── dashboard.html
    ├── script.js
    ├── config.js
    └── style.css
~~~

## Upgrade and run

The new chaincode adds GetMyIdentity. If blocksecure is currently committed as version 2.0, sequence 2, deploy the updated chaincode as version 2.1, sequence 3. Do not reset the Fabric network or remove existing ledger data.

Full local setup, required .env values, Fabric CA configuration, frontend startup, and backup notes are in backend/README.md.

## Local checks

From blocksecure-chaincode:

~~~bash
go test ./...
go build ./...
~~~

From backend:

~~~bash
npm install
npm test
npm start
~~~

Run the static frontend from frontend:

~~~bash
python3 -m http.server 5500
~~~

Open http://localhost:5500.

## Legacy identity

The former shared User2@org1.example.com Fabric identity and its existing application signing-key registration are left intact. New Option B accounts receive separate Fabric identities and independent signing-key records. Existing legacy ledger messages are not deleted or migrated.

## Developer

Hammal Baloch
