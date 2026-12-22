# BlockSecure - Security Test Results

Generated: 2026-11-29 15:47  |  Result: **17/17 passed**

| ID | Test case | Expected | Actual | Result |
|---|---|---|---|---|
| TC1 | Valid record, original data | VALID | VALID | PASS |
| TC2 | Receiver verifies original data | VALID | VALID | PASS |
| TC3 | Data modified after sending | TAMPERED | TAMPERED | PASS |
| TC4 | Avalanche: 1-char change alters hash (>30/64 hex digits) | True | True | PASS |
| TC5 | File with one byte flipped gives different hash | True | True | PASS |
| TC6 | Attacker signs record claiming to be alice | FORGED | FORGED | PASS |
| TC7 | Record field altered after signing (receiver changed) | FORGED | FORGED | PASS |
| TC8 | Corrupted signature string | False | False | PASS |
| TC9 | Unregistered user tries to send | UNAUTHORIZED | UNAUTHORIZED | PASS |
| TC10 | Auditor (read-only role) tries to send | UNAUTHORIZED | UNAUTHORIZED | PASS |
| TC11 | Send to revoked user | UNAUTHORIZED | UNAUTHORIZED | PASS |
| TC12 | Auditor may verify but not send | (True, False) | (True, False) | PASS |
| TC13 | Same record submitted twice (replay) | REPLAY | REPLAY | PASS |
| TC14 | Record with old timestamp (1 hour) | REPLAY | REPLAY | PASS |
| TC15 | Encrypted message decrypts for intended receiver | b'Quarterly report v1 - confidential' | b'Quarterly report v1 - confidential' | PASS |
| TC16 | Wrong key cannot decrypt | rejected | rejected | PASS |
| TC17 | Ciphertext modified in transit is rejected | rejected | rejected | PASS |

## Cryptographic operation timing (average)

| Operation | Time (ms) |
|---|---|
| SHA-256 hash of 1 MB | 5.060 |
| ECDSA sign record | 0.072 |
| ECDSA verify record | 0.137 |
| AES-GCM encrypt 1 MB | 12.908 |
