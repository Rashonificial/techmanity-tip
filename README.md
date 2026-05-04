# techmanity-tip — Self-Sovereign Identity SDK

### *Generate a `did:techmanity` Decentralized Identifier, sign Verifiable Credentials, and verify them — in 30 seconds. No server. No account. No corporation.*

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-brightgreen)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![W3C DID Core v1.0](https://img.shields.io/badge/W3C-DID%20Core%20v1.0-005A9C)](https://www.w3.org/TR/did-core/)
[![Techmanity Stack](https://img.shields.io/badge/Techmanity%20Stack-Layer%200%20·%20Identity-teal)](https://zenodo.org/search?q=metadata.creators.person_or_org.name%3A%22Rahming%2C+Rashon%22)
[![Ed25519](https://img.shields.io/badge/Cryptography-Ed25519-orange)](https://www.rfc-editor.org/rfc/rfc8037)

---

> *"Your identity should not belong to the platform that happened to host your last commit."*
> — Rashon Rahming, TIP v9.0 White Paper

---

## What Is TIP?

The **Techmanity Identity Protocol (TIP) v9.0** is the foundational layer — **Layer 0** — of the 23-layer [Techmanity Stack](https://zenodo.org/search?q=metadata.creators.person_or_org.name%3A%22Rahming%2C+Rashon%22): the world's first complete sovereign web infrastructure.

TIP provides every technologist with a **portable, cryptographically verifiable, user-owned professional identity** — a `did:techmanity` Decentralized Identifier — that they control through a private key that never leaves their device. It aggregates credentials (GitHub contributions, academic degrees, employment history, patents) into a single **Builder Identity Object (BIO)**, signed by independent Authoritative Verification Sources (AVS) and shareable with any employer, collaborator, or platform in under three seconds.

**This library is the developer entry point to the entire Techmanity Stack.** Every subsequent layer — the Personal Stack Web (Layer 1), KNOWDES sovereign communication (Layer 2), WEBBIUM value routing, the Rahmn Standard intelligence metrics, WEBBOTICS physical execution — begins here.

### W3C Standards Compliance

| Standard | Specification | Compliance |
|---|---|---|
| Decentralized Identifiers | W3C DID Core v1.0 (July 2022) | ✅ Full `did:techmanity` method |
| Verifiable Credentials | W3C VC Data Model v1.1 | ✅ Ed25519Signature2020 proofs |
| Key encoding | Multibase base58btc (prefix `z`) | ✅ Implemented internally |
| Digital signatures | Ed25519 (RFC 8037 / FIPS 186-5) | ✅ Via `cryptography` library |
| Proof format | Data Integrity Ed25519Signature2020 | ✅ Canonical JSON signing |

---

## Quickstart

```bash
# 1. Clone
git clone https://github.com/techmanity/techmanity-tip.git
cd techmanity-tip

# 2. Install (one dependency)
pip install -r requirements.txt

# 3. Run the live demo
python demo.py
```

### Expected Output (excerpt)

```
  Techmanity Identity Protocol — TIP v9.0
  Layer 0 of the Techmanity Stack
  W3C DID Core v1.0  ·  Verifiable Credentials v1.1

┌──────────────────────────────────────────────────────────────┐
│  Step 1 — Key Generation (Ed25519)                           │
└──────────────────────────────────────────────────────────────┘
  Algorithm:                   Ed25519  (RFC 8037 / FIPS 186-5)
  Private key seed (hex):      a3f2b1c8d7e4f0a5c6b2...
  Public key (multibase):      z6MkhaXgBZDvotDkL525...
  ✅  Seed round-trip verified

┌──────────────────────────────────────────────────────────────┐
│  Step 2 — DID Creation (did:techmanity)                      │
└──────────────────────────────────────────────────────────────┘
  DID:   did:techmanity:z6MkhaXgBZDvotDkL5257faiztiGiC2...
  ✅  DID resolved locally — no network required.

┌──────────────────────────────────────────────────────────────┐
│  Step 5 — Credential Verification                            │
└──────────────────────────────────────────────────────────────┘
  ✅  Credential verified successfully.

┌──────────────────────────────────────────────────────────────┐
│  Step 6 — Tamper Detection                                   │
└──────────────────────────────────────────────────────────────┘
  ❌  Tampered credential rejected as expected.
  ❌  Wrong public key rejected correctly.
  ❌  Credential with missing proof rejected correctly.
  ❌  Corrupted signature rejected correctly.

══════════════════════════════════════════════════════════════
  TIP v9.0 Identity Demo Complete
  did:techmanity — W3C-conformant, self-sovereign,
                    portable, cryptographically verifiable
                    professional identity.
  Invented by Rashon Rahming | Techmanity Foundation
══════════════════════════════════════════════════════════════
```

---

## API Reference

### Key Management

```python
import tip

# Generate a new Ed25519 keypair
private_key_bytes, public_key_bytes = tip.generate_keypair()
# private_key_bytes: 32-byte seed  |  public_key_bytes: 32-byte key

# Reconstruct a private key from its seed
private_key = tip.private_key_from_seed(private_key_bytes)

# Encode public key as multibase base58btc (for DIDs and DID Documents)
multibase = tip.public_key_to_multibase(public_key_bytes)
# → "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"

# Decode multibase back to bytes
pub_bytes = tip.public_key_from_multibase(multibase)
```

### DID Method

```python
# Generate a did:techmanity identifier
did = tip.generate_did(public_key_bytes)
# → "did:techmanity:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"

# Resolve a DID to its raw public key (local, offline)
pub = tip.resolve_did(did)
# → bytes (32 bytes, Ed25519 public key)
```

### DID Document

```python
# Generate an optional recovery keypair
_, recovery_pub = tip.generate_keypair()

# Create a W3C-conformant DID Document
doc = tip.create_did_document(
    did,
    public_key_bytes,
    also_known_as=["https://alice.example.com"],
    service_endpoints=[{
        "id": f"{did}#agent",
        "type": "TechmanityAgent",
        "serviceEndpoint": "https://vault.example.com/agent",
    }],
    recovery_key_bytes=recovery_pub,   # adds #recovery-1, TIP §4.5
)
```

### Verifiable Credentials

```python
# Issue a signed Verifiable Credential
vc = tip.issue_credential(
    subject_did=did,
    claims={"name": "Alice", "skill": "sovereign identity"},
    issuer_private_key=private_key_bytes,
    issuer_did=did,
    credential_type="TipDeveloperCredential",
)

# Verify a credential (auto-resolves public key from proof.verificationMethod)
is_valid = tip.verify_credential(vc)
# → True

# Verify with explicit public key
is_valid = tip.verify_credential(vc, public_key_bytes=public_key_bytes)
# → True

# Tamper detection
import copy
tampered = copy.deepcopy(vc)
tampered["credentialSubject"]["skill"] = "blockchain expert"
tip.verify_credential(tampered)
# → False  (Ed25519 signature is a mathematical guarantee)
```

---

## Architecture

```
techmanity-tip/
├── tip.py           # Core library — all key management, DID, and VC logic
├── demo.py          # Live 6-step demonstration (offline, < 10 seconds)
├── test_tip.py      # Comprehensive pytest suite (9 test classes, 80+ tests)
├── requirements.txt # One dependency: cryptography>=41.0.0
├── LICENSE          # MIT
└── README.md        # This file
```

### Internal Module Structure (`tip.py`)

| Section | Functions | Purpose |
|---|---|---|
| Base58 | `_base58_encode`, `_base58_decode` | Internal base58btc — no extra imports |
| Key Management | `generate_keypair`, `private_key_to_seed`, `private_key_from_seed`, `public_key_to_multibase`, `public_key_from_multibase` | Ed25519 key operations |
| DID Method | `generate_did`, `resolve_did` | `did:techmanity` creation and local resolution |
| DID Document | `create_did_document` | W3C DID Core v1.0 conformant documents |
| Verifiable Credentials | `issue_credential`, `sign_credential`, `verify_credential` | W3C VC Data Model v1.1 |
| Helpers | `_canonicalize`, `_utc_now_iso` | Deterministic serialisation and timestamps |

---

## Running Tests

```bash
pip install pytest
pytest test_tip.py -v
```

**9 test classes covering:**

| Class | What It Tests |
|---|---|
| `TestKeyManagement` | Keypair generation, seed round-trip, multibase encode/decode |
| `TestBase58` | Internal base58btc encoder/decoder (edge cases, round-trips) |
| `TestDIDMethod` | DID format, resolve_did correctness, all invalid input rejections |
| `TestDIDDocument` | All W3C-required fields, contexts, service endpoints, recovery key |
| `TestCredentialIssuance` | Proof structure, issuer, issuanceDate, type array, claim handling |
| `TestCredentialVerification` | Valid passes, all tamper variants fail, wrong key fails |
| `TestDeterministicSigning` | Ed25519 determinism, canonical JSON sorting and whitespace |
| `TestEdgeCases` | Nested claims, multiple services, cross-issuer rejection, re-signing |
| `TestFailureModes` | Empty dict, None proof, invalid base58, scale uniqueness |

---

## Why TIP?

The global technical workforce of 50 million builders has no unified infrastructure for managing professional identity. A software engineer's contributions are scattered across:

- **GitHub** (Microsoft-owned) — commit history lost on org departure
- **LinkedIn** (Microsoft-owned) — self-reported, non-portable, unverified
- **Employer HR systems** — inaccessible on termination
- **arXiv, USPTO, conference proceedings** — siloed, unverifiable

Three structural forces are converging to make this untenable:

1. **The Verification Cost Crisis** — the global recruiting industry spends $200B+ annually on hiring, with a 30–50% first-year failure rate on technical hires. The root cause is unverifiable credentials.

2. **The Global Portability Failure** — credential systems designed for domestic labor markets systematically disadvantage technically excellent builders outside established talent centers.

3. **The AI Credential Inflation Collapse** — generative AI now produces convincing resumes, code samples, and reference letters at zero cost. A 2024 study found 46% of job seekers used AI to write their resumes; LinkedIn reported a 700% increase in fake accounts. When trust in self-reported credentials collapses, cryptographic verification does not become preferable — **it becomes the only remaining option with information content.**

TIP provides the cryptographic foundation: a `did:techmanity` identifier that no platform owns, verifiable credentials that cannot be forged without the holder's private key, and a selective disclosure model that gives builders control over what they share, with whom, and for how long.

*(Source: TIP v9.0 White Paper §1.6, Rashon Rahming, Techmanity Foundation, March 2026)*

---

## The Techmanity Stack

`techmanity-tip` implements **Layer 0** of the 23-layer Techmanity Stack. Every subsequent layer depends on it:

| Layer | Component | Depends on TIP |
|---|---|---|
| **0** | **TIP — Identity** (this library) | — |
| 1 | PSW — Personal Stack Web | `did:techmanity` for node identity |
| 2 | KNOWDES — Sovereign Communication | Signed INTENTs via TIP DIDs |
| 2 | MetaMesh — Execution Web | ActionLink authorization |
| Economic | WEBBIUM ($WBM) | Identity-bound transactions |
| Measurement | Rahmn Standard ($Rⁱ) | Credential-verified capability profiles |
| 22 | WEBBOTICS — Physical Execution | Robot and operator identity (WKEY) |

**Full White Paper Collection:**
[https://zenodo.org/search?q=metadata.creators.person_or_org.name%3A%22Rahming%2C+Rashon%22](https://zenodo.org/search?q=metadata.creators.person_or_org.name%3A%22Rahming%2C+Rashon%22)

---

## Author

**Rashon Rahming**
Founder, Techmanity Foundation
Independent Scholar · Harvard Affiliate · ≈80× Published Author
Creator of the Techmanity Stack and the Rahmn Standard

> *"A builder should not lose their life's work because they changed employers. Your contributions should outlive every company you have ever worked for, every platform that has ever hosted your code, and every institution that has ever employed you."*
>
> — TIP v9.0 White Paper, Conclusion

Companion Work: *Techlovergy: The Technology of Love* (ISBN 9798230289326, 2025)

---

## License

MIT License — see [LICENSE](LICENSE)

```
Copyright (c) 2026 Rashon Rahming, Techmanity Foundation

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
```

---

*Layer 0 of the sovereign web. The foundation everything else is built on.*
*Invented by Rashon Rahming | Techmanity Foundation © 2026*
