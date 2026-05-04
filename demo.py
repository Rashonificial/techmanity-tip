"""
================================================================================
Techmanity Identity Protocol (TIP) v9.0 — Live Demonstration
================================================================================
Invented by:  Rashon Rahming
Organization: Techmanity Foundation
Date:         April 2026
License:      MIT

This script demonstrates the complete TIP v9.0 workflow entirely offline:

    Step 1 — Key Generation
    Step 2 — DID Creation (did:techmanity)
    Step 3 — DID Document (W3C-conformant)
    Step 4 — Issue Verifiable Credential
    Step 5 — Verify Credential (✅ passes)
    Step 6 — Tamper Detection (❌ rejected)

No server. No account. No corporation.
================================================================================
"""

import json
import sys

import tip


# ─── Visual helpers ──────────────────────────────────────────────────────────

def _section(title: str) -> None:
    width = 62
    print()
    print("┌" + "─" * width + "┐")
    padded = f"  {title}"
    print(f"│{padded:<{width}}│")
    print("└" + "─" * width + "┘")


def _kv(label: str, value: str, indent: int = 2) -> None:
    prefix = " " * indent
    print(f"{prefix}{label:<28} {value}")


def _ok(msg: str) -> None:
    print(f"  ✅  {msg}")


def _fail(msg: str) -> None:
    print(f"  ❌  {msg}")


def _divider() -> None:
    print("  " + "·" * 58)


# ─── Demo ────────────────────────────────────────────────────────────────────

def main() -> None:
    print()
    print("  Techmanity Identity Protocol — TIP v9.0")
    print("  Layer 0 of the Techmanity Stack")
    print("  W3C DID Core v1.0  ·  Verifiable Credentials v1.1")
    print("  Invented by Rashon Rahming  |  Techmanity Foundation © 2026")
    print()

    # ──────────────────────────────────────────────────────────────
    # Step 1: Key Generation
    # ──────────────────────────────────────────────────────────────
    _section("Step 1 — Key Generation (Ed25519)")

    private_key_bytes, public_key_bytes = tip.generate_keypair()
    multibase_pub = tip.public_key_to_multibase(public_key_bytes)

    _kv("Algorithm:", "Ed25519  (RFC 8037 / FIPS 186-5)")
    _kv("Private key seed (hex):", private_key_bytes.hex()[:32] + "...")
    _kv("Public key (hex):", public_key_bytes.hex()[:32] + "...")
    _kv("Public key (multibase):", multibase_pub[:20] + "...")
    _kv("Key length (bytes):", f"{len(private_key_bytes)} private  ·  {len(public_key_bytes)} public")
    print()
    print("  Note: Private key seed never leaves your device.")
    print("        The Techmanity Foundation cannot access it — architectural guarantee.")

    # Seed round-trip verification
    recovered_private = tip.private_key_from_seed(private_key_bytes)
    recovered_pub = recovered_private.public_key()
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    recovered_pub_bytes = recovered_pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert recovered_pub_bytes == public_key_bytes, "Seed round-trip failed!"
    _ok("Seed round-trip verified — reconstruction matches original keypair.")

    # ──────────────────────────────────────────────────────────────
    # Step 2: DID Creation
    # ──────────────────────────────────────────────────────────────
    _section("Step 2 — DID Creation (did:techmanity)")

    did = tip.generate_did(public_key_bytes)

    _kv("DID:", did)
    _kv("Method:", "did:techmanity")
    _kv("Identifier:", multibase_pub[:28] + "...")
    _kv("Encoding:", "base58btc multibase (prefix 'z')")
    print()

    # Resolve the DID back to the public key
    resolved_pub = tip.resolve_did(did)
    assert resolved_pub == public_key_bytes, "DID resolution mismatch!"
    _ok("DID resolved locally — public key matches original. No network required.")

    # ──────────────────────────────────────────────────────────────
    # Step 3: DID Document
    # ──────────────────────────────────────────────────────────────
    _section("Step 3 — DID Document (W3C DID Core v1.0)")

    # Generate a recovery keypair
    recovery_priv, recovery_pub = tip.generate_keypair()
    recovery_did = tip.generate_did(recovery_pub)

    # Service endpoint — TIP Agent
    services = [
        {
            "id": f"{did}#tip-agent",
            "type": "TechmanityAgent",
            "serviceEndpoint": "https://vault.example.com/agent",
        }
    ]

    doc = tip.create_did_document(
        did,
        public_key_bytes,
        also_known_as=["https://alice.example.com"],
        service_endpoints=services,
        recovery_key_bytes=recovery_pub,
    )

    print()
    print(tip.format_did_document(doc))
    print()

    # Validate document structure
    assert doc["id"] == did
    assert "https://www.w3.org/ns/did/v1" in doc["@context"]
    assert len(doc["verificationMethod"]) == 2   # primary + recovery
    assert doc["capabilityDelegation"] != []      # recovery key populated
    assert len(doc["service"]) == 1
    _ok("DID Document is W3C-conformant.")
    _ok("Primary key (#keys-1) and recovery key (#recovery-1) registered.")
    _ok("capabilityDelegation references recovery key — TIP §4.5 compliant.")
    _ok("Service endpoint (TechmanityAgent) registered.")

    # ──────────────────────────────────────────────────────────────
    # Step 4: Issue Verifiable Credential
    # ──────────────────────────────────────────────────────────────
    _section("Step 4 — Issue Verifiable Credential (VC Data Model v1.1)")

    # Subject: Alice, issued to herself as a developer credential
    vc = tip.issue_credential(
        subject_did=did,
        claims={
            "name": "Alice",
            "skill": "sovereign identity",
        },
        issuer_private_key=private_key_bytes,
        issuer_did=did,
        credential_type="TipDeveloperCredential",
    )

    print()
    print(tip.format_credential(vc))
    print()

    # Validate structure
    assert "proof" in vc
    assert vc["proof"]["type"] == "Ed25519Signature2020"
    assert vc["proof"]["proofPurpose"] == "assertionMethod"
    assert vc["credentialSubject"]["name"] == "Alice"
    assert vc["credentialSubject"]["skill"] == "sovereign identity"
    assert "TipDeveloperCredential" in vc["type"]
    _ok("Credential issued with Ed25519Signature2020 proof.")
    _ok("Proof is bound to issuer DID — unforgeable without private key.")

    # ──────────────────────────────────────────────────────────────
    # Step 5: Verify Credential
    # ──────────────────────────────────────────────────────────────
    _section("Step 5 — Credential Verification")

    print()
    print("  Verifying proof over canonical JSON serialisation...")
    print("  Public key resolved from proof.verificationMethod (local, offline).")
    print()

    result = tip.verify_credential(vc)

    if result:
        _ok("Credential verified successfully.")
        _kv("  Issuer DID:", tip.did_summary(vc["issuer"]))
        _kv("  Subject DID:", tip.did_summary(vc["credentialSubject"]["id"]))
        _kv("  Credential type:", ", ".join(vc["type"]))
        _kv("  Proof type:", vc["proof"]["type"])
        _kv("  Issued at:", vc["issuanceDate"])
    else:
        print("  UNEXPECTED: Verification failed on a valid credential.")
        sys.exit(1)

    # ──────────────────────────────────────────────────────────────
    # Step 6: Tamper Detection
    # ──────────────────────────────────────────────────────────────
    _section("Step 6 — Tamper Detection")

    print()
    print("  Simulating adversarial credential modification...")
    print("  Original skill: 'sovereign identity'")
    print("  Tampered skill: 'blockchain expert'")
    print()

    import copy
    tampered_vc = copy.deepcopy(vc)
    tampered_vc["credentialSubject"]["skill"] = "blockchain expert"

    tamper_result = tip.verify_credential(tampered_vc)

    if not tamper_result:
        _fail("Tampered credential rejected as expected.")
        print()
        print("  The Ed25519 signature is computed over a canonical hash of")
        print("  all credential fields. Any modification — even a single")
        print("  character — produces a different byte string, and the")
        print("  signature fails to verify. This is a mathematical guarantee,")
        print("  not a policy rule. The Techmanity Foundation cannot override it.")
    else:
        print("  SECURITY FAILURE: Tampered credential accepted!")
        sys.exit(1)

    _divider()

    # Additional tamper scenarios
    print()
    print("  Additional tamper scenarios:")
    print()

    # Wrong public key
    _, wrong_pub = tip.generate_keypair()
    wrong_key_result = tip.verify_credential(vc, public_key_bytes=wrong_pub)
    if not wrong_key_result:
        _fail("Wrong public key rejected correctly.")

    # Missing proof
    no_proof = {k: v for k, v in vc.items() if k != "proof"}
    no_proof_result = tip.verify_credential(no_proof)
    if not no_proof_result:
        _fail("Credential with missing proof rejected correctly.")

    # Corrupted signature
    corrupted_vc = copy.deepcopy(vc)
    corrupted_vc["proof"]["proofValue"] = "zCorruptedSignatureAAAAAAAAAAAAAAAAAAAAA"
    corrupt_result = tip.verify_credential(corrupted_vc)
    if not corrupt_result:
        _fail("Corrupted signature rejected correctly.")

    # ──────────────────────────────────────────────────────────────
    # Final Banner
    # ──────────────────────────────────────────────────────────────
    print()
    print("══════════════════════════════════════════════════════════")
    print("  TIP v9.0 Identity Demo Complete")
    print("  did:techmanity — W3C-conformant, self-sovereign,")
    print("                    portable, cryptographically verifiable")
    print("                    professional identity.")
    print("  Invented by Rashon Rahming | Techmanity Foundation")
    print("══════════════════════════════════════════════════════════")
    print()
    print("  Layer 0 of the Techmanity Stack — foundation of the sovereign web.")
    print()
    print("  White Paper:")
    print("  https://zenodo.org/search?q=metadata.creators.person_or_org")
    print("  .name%3A%22Rahming%2C+Rashon%22")
    print()


if __name__ == "__main__":
    main()
