"""
================================================================================
Techmanity Identity Protocol (TIP) v9.0 — Comprehensive Test Suite
================================================================================
Invented by:  Rashon Rahming
Organization: Techmanity Foundation
Date:         April 2026
License:      MIT

Run with:  pytest test_tip.py -v
================================================================================
"""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

import tip
from tip import (
    _base58_decode,
    _base58_encode,
    _canonicalize,
    create_did_document,
    generate_did,
    generate_keypair,
    issue_credential,
    private_key_from_seed,
    private_key_to_seed,
    public_key_from_multibase,
    public_key_to_multibase,
    resolve_did,
    sign_credential,
    verify_credential,
)


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture(scope="module")
def keypair() -> tuple[bytes, bytes]:
    """A single module-scoped keypair for tests that only read."""
    return generate_keypair()


@pytest.fixture(scope="module")
def issuer_did_and_keys(keypair) -> dict:
    priv, pub = keypair
    did = generate_did(pub)
    return {"priv": priv, "pub": pub, "did": did}


@pytest.fixture(scope="module")
def base_credential(issuer_did_and_keys) -> dict:
    """A valid, signed credential for verification tests."""
    iss = issuer_did_and_keys
    return issue_credential(
        subject_did=iss["did"],
        claims={"name": "Alice", "skill": "sovereign identity"},
        issuer_private_key=iss["priv"],
        issuer_did=iss["did"],
        credential_type="TipDeveloperCredential",
    )


# ============================================================================
# Class 1: Key Management
# ============================================================================

class TestKeyManagement:

    def test_generate_keypair_returns_two_bytes_objects(self):
        priv, pub = generate_keypair()
        assert isinstance(priv, bytes)
        assert isinstance(pub, bytes)

    def test_private_key_is_32_bytes(self):
        priv, _ = generate_keypair()
        assert len(priv) == 32

    def test_public_key_is_32_bytes(self):
        _, pub = generate_keypair()
        assert len(pub) == 32

    def test_two_keypairs_are_unique(self):
        priv1, pub1 = generate_keypair()
        priv2, pub2 = generate_keypair()
        assert priv1 != priv2
        assert pub1 != pub2

    def test_private_key_to_seed_returns_32_bytes(self, keypair):
        priv, _ = keypair
        seed = private_key_to_seed(priv)
        assert len(seed) == 32

    def test_private_key_to_seed_is_idempotent(self, keypair):
        priv, _ = keypair
        assert private_key_to_seed(priv) == private_key_to_seed(priv)

    def test_private_key_to_seed_rejects_wrong_length(self):
        with pytest.raises(ValueError, match="32 bytes"):
            private_key_to_seed(b"\x00" * 31)

    def test_private_key_to_seed_rejects_empty(self):
        with pytest.raises(ValueError):
            private_key_to_seed(b"")

    def test_seed_round_trip_recovers_correct_public_key(self, keypair):
        priv, pub = keypair
        recovered = private_key_from_seed(priv)
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        recovered_pub = recovered.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert recovered_pub == pub

    def test_private_key_from_seed_rejects_wrong_length(self):
        with pytest.raises(ValueError, match="32 bytes"):
            private_key_from_seed(b"\x01" * 16)

    def test_multibase_encoding_starts_with_z(self, keypair):
        _, pub = keypair
        mb = public_key_to_multibase(pub)
        assert mb.startswith("z")

    def test_multibase_encoding_is_string(self, keypair):
        _, pub = keypair
        mb = public_key_to_multibase(pub)
        assert isinstance(mb, str)

    def test_multibase_encoding_minimum_length(self, keypair):
        _, pub = keypair
        mb = public_key_to_multibase(pub)
        assert len(mb) > 32   # base58 of 32 bytes plus 'z' prefix

    def test_multibase_round_trip(self, keypair):
        _, pub = keypair
        mb = public_key_to_multibase(pub)
        decoded = public_key_from_multibase(mb)
        assert decoded == pub

    def test_public_key_to_multibase_rejects_wrong_length(self):
        with pytest.raises(ValueError):
            public_key_to_multibase(b"\x00" * 31)

    def test_public_key_from_multibase_rejects_wrong_prefix(self, keypair):
        _, pub = keypair
        mb = public_key_to_multibase(pub)
        bad_prefix = "u" + mb[1:]  # change 'z' to 'u' (base64url)
        with pytest.raises(ValueError, match="prefix"):
            public_key_from_multibase(bad_prefix)

    def test_different_keys_produce_different_multibase(self):
        _, pub1 = generate_keypair()
        _, pub2 = generate_keypair()
        assert public_key_to_multibase(pub1) != public_key_to_multibase(pub2)


# ============================================================================
# Class 2: Base58 Internal Implementation
# ============================================================================

class TestBase58:

    def test_encode_decode_round_trip(self):
        data = bytes(range(32))
        assert _base58_decode(_base58_encode(data)) == data

    def test_encode_all_zeros(self):
        data = b"\x00\x00\x00"
        encoded = _base58_encode(data)
        assert encoded == "111"
        assert _base58_decode(encoded) == data

    def test_encode_single_byte(self):
        assert _base58_encode(b"\x00") == "1"
        assert _base58_encode(b"\x01") == "2"

    def test_decode_invalid_character_raises(self):
        with pytest.raises(ValueError, match="Invalid base58"):
            _base58_decode("0OIl")  # characters excluded from base58btc

    def test_round_trip_32_bytes(self, keypair):
        _, pub = keypair
        assert _base58_decode(_base58_encode(pub)) == pub

    def test_encode_is_deterministic(self, keypair):
        _, pub = keypair
        assert _base58_encode(pub) == _base58_encode(pub)

    def test_different_inputs_different_outputs(self):
        assert _base58_encode(b"\x01") != _base58_encode(b"\x02")


# ============================================================================
# Class 3: DID Method
# ============================================================================

class TestDIDMethod:

    def test_generate_did_format(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        assert did.startswith("did:techmanity:")

    def test_generate_did_has_three_colon_parts(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        parts = did.split(":")
        assert len(parts) == 3
        assert parts[0] == "did"
        assert parts[1] == "techmanity"

    def test_generate_did_identifier_starts_with_z(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        identifier = did.split(":")[2]
        assert identifier.startswith("z")

    def test_generate_did_is_deterministic(self, keypair):
        _, pub = keypair
        assert generate_did(pub) == generate_did(pub)

    def test_different_keys_produce_different_dids(self):
        _, pub1 = generate_keypair()
        _, pub2 = generate_keypair()
        assert generate_did(pub1) != generate_did(pub2)

    def test_resolve_did_returns_correct_bytes(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        resolved = resolve_did(did)
        assert resolved == pub

    def test_resolve_did_returns_32_bytes(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        resolved = resolve_did(did)
        assert len(resolved) == 32

    def test_resolve_did_rejects_wrong_method(self):
        with pytest.raises(ValueError, match="method"):
            resolve_did("did:web:example.com")

    def test_resolve_did_rejects_missing_method(self):
        with pytest.raises(ValueError):
            resolve_did("did::z6Mk123")

    def test_resolve_did_rejects_too_few_parts(self):
        with pytest.raises(ValueError):
            resolve_did("did:techmanity")

    def test_resolve_did_rejects_too_many_parts(self):
        with pytest.raises(ValueError):
            resolve_did("did:techmanity:z123:extra")

    def test_resolve_did_rejects_empty_identifier(self):
        with pytest.raises(ValueError):
            resolve_did("did:techmanity:")

    def test_resolve_did_rejects_non_multibase_identifier(self):
        with pytest.raises(ValueError):
            resolve_did("did:techmanity:notmultibase123")

    def test_resolve_did_rejects_non_string(self):
        with pytest.raises((ValueError, AttributeError)):
            resolve_did(12345)  # type: ignore[arg-type]

    def test_did_round_trip(self):
        _, pub = generate_keypair()
        did = generate_did(pub)
        assert resolve_did(did) == pub


# ============================================================================
# Class 4: DID Document
# ============================================================================

class TestDIDDocument:

    def test_document_contains_w3c_context(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert "https://www.w3.org/ns/did/v1" in doc["@context"]

    def test_document_contains_tip_context(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert "https://techmanity.org/ns/tip/v1" in doc["@context"]

    def test_document_id_matches_did(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert doc["id"] == did

    def test_document_has_verification_method(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert "verificationMethod" in doc
        assert len(doc["verificationMethod"]) >= 1

    def test_primary_key_id_is_keys_1(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        vm = doc["verificationMethod"][0]
        assert vm["id"] == f"{did}#keys-1"

    def test_primary_key_type_is_ed25519(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        vm = doc["verificationMethod"][0]
        assert vm["type"] == "Ed25519VerificationKey2020"

    def test_primary_key_multibase_matches(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        vm = doc["verificationMethod"][0]
        expected = public_key_to_multibase(pub)
        assert vm["publicKeyMultibase"] == expected

    def test_authentication_references_primary_key(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert f"{did}#keys-1" in doc["authentication"]

    def test_assertion_method_references_primary_key(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert f"{did}#keys-1" in doc["assertionMethod"]

    def test_key_agreement_references_primary_key(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert f"{did}#keys-1" in doc["keyAgreement"]

    def test_capability_invocation_references_primary_key(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert f"{did}#keys-1" in doc["capabilityInvocation"]

    def test_created_timestamp_present(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert "created" in doc
        assert doc["created"].endswith("Z")

    def test_updated_timestamp_present(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert "updated" in doc
        assert doc["updated"].endswith("Z")

    def test_version_id_is_one(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert doc["versionId"] == "1"

    def test_service_endpoints_replicated_correctly(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        services = [
            {"id": f"{did}#agent", "type": "TechmanityAgent",
             "serviceEndpoint": "https://vault.example.com"},
            {"id": f"{did}#repo", "type": "LinkedDomains",
             "serviceEndpoint": "https://example.com"},
        ]
        doc = create_did_document(did, pub, service_endpoints=services)
        assert len(doc["service"]) == 2
        assert doc["service"][0]["type"] == "TechmanityAgent"
        assert doc["service"][1]["type"] == "LinkedDomains"

    def test_service_endpoint_missing_field_raises(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        bad_service = [{"id": f"{did}#agent", "type": "TechmanityAgent"}]  # missing serviceEndpoint
        with pytest.raises(ValueError, match="serviceEndpoint"):
            create_did_document(did, pub, service_endpoints=bad_service)

    def test_recovery_key_adds_second_verification_method(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        _, recovery_pub = generate_keypair()
        doc = create_did_document(did, pub, recovery_key_bytes=recovery_pub)
        assert len(doc["verificationMethod"]) == 2

    def test_recovery_key_id_is_recovery_1(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        _, recovery_pub = generate_keypair()
        doc = create_did_document(did, pub, recovery_key_bytes=recovery_pub)
        recovery_vm = doc["verificationMethod"][1]
        assert recovery_vm["id"] == f"{did}#recovery-1"

    def test_capability_delegation_empty_without_recovery_key(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert doc["capabilityDelegation"] == []

    def test_capability_delegation_populated_with_recovery_key(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        _, recovery_pub = generate_keypair()
        doc = create_did_document(did, pub, recovery_key_bytes=recovery_pub)
        assert f"{did}#recovery-1" in doc["capabilityDelegation"]

    def test_also_known_as_included(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub, also_known_as=["https://alice.example.com"])
        assert "alsoKnownAs" in doc
        assert "https://alice.example.com" in doc["alsoKnownAs"]

    def test_no_service_field_without_endpoints(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        assert "service" not in doc

    def test_document_serialisable_to_json(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        serialised = json.dumps(doc)
        parsed = json.loads(serialised)
        assert parsed["id"] == did


# ============================================================================
# Class 5: Verifiable Credentials — Issuance
# ============================================================================

class TestCredentialIssuance:

    def test_issued_credential_has_proof(self, base_credential):
        assert "proof" in base_credential

    def test_proof_type_is_ed25519(self, base_credential):
        assert base_credential["proof"]["type"] == "Ed25519Signature2020"

    def test_proof_has_verification_method(self, base_credential):
        assert "verificationMethod" in base_credential["proof"]

    def test_proof_has_proof_value(self, base_credential):
        assert "proofValue" in base_credential["proof"]
        assert base_credential["proof"]["proofValue"].startswith("z")

    def test_proof_purpose_is_assertion_method(self, base_credential):
        assert base_credential["proof"]["proofPurpose"] == "assertionMethod"

    def test_proof_has_created_timestamp(self, base_credential):
        assert "created" in base_credential["proof"]
        assert base_credential["proof"]["created"].endswith("Z")

    def test_issuer_present(self, base_credential, issuer_did_and_keys):
        assert base_credential["issuer"] == issuer_did_and_keys["did"]

    def test_issuance_date_present(self, base_credential):
        assert "issuanceDate" in base_credential
        assert base_credential["issuanceDate"].endswith("Z")

    def test_credential_subject_has_id(self, base_credential, issuer_did_and_keys):
        assert base_credential["credentialSubject"]["id"] == issuer_did_and_keys["did"]

    def test_credential_subject_contains_claims(self, base_credential):
        assert base_credential["credentialSubject"]["name"] == "Alice"
        assert base_credential["credentialSubject"]["skill"] == "sovereign identity"

    def test_type_array_contains_verifiable_credential(self, base_credential):
        assert "VerifiableCredential" in base_credential["type"]

    def test_type_array_contains_custom_type(self, base_credential):
        assert "TipDeveloperCredential" in base_credential["type"]

    def test_context_contains_vc_context(self, base_credential):
        assert "https://www.w3.org/2018/credentials/v1" in base_credential["@context"]

    def test_empty_claims_accepted(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        vc = issue_credential(iss["did"], {}, iss["priv"], iss["did"])
        assert "proof" in vc
        assert vc["credentialSubject"]["id"] == iss["did"]

    def test_custom_credential_type(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        vc = issue_credential(
            iss["did"], {"org": "Techmanity"},
            iss["priv"], iss["did"],
            credential_type="GitHubAccountCredential",
        )
        assert "GitHubAccountCredential" in vc["type"]
        assert "VerifiableCredential" in vc["type"]

    def test_default_type_is_verifiable_credential(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        vc = issue_credential(iss["did"], {}, iss["priv"], iss["did"])
        assert vc["type"] == ["VerifiableCredential"]

    def test_empty_subject_did_raises(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        with pytest.raises(ValueError, match="subject_did"):
            issue_credential("", {}, iss["priv"], iss["did"])

    def test_empty_issuer_did_raises(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        with pytest.raises(ValueError, match="issuer_did"):
            issue_credential(iss["did"], {}, iss["priv"], "")

    def test_claims_must_be_dict(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        with pytest.raises(ValueError, match="claims"):
            issue_credential(iss["did"], "not a dict", iss["priv"], iss["did"])  # type: ignore[arg-type]


# ============================================================================
# Class 6: Verifiable Credentials — Verification
# ============================================================================

class TestCredentialVerification:

    def test_valid_credential_verifies_true(self, base_credential):
        assert verify_credential(base_credential) is True

    def test_valid_credential_verifies_with_explicit_public_key(
        self, base_credential, keypair
    ):
        _, pub = keypair
        assert verify_credential(base_credential, public_key_bytes=pub) is True

    def test_tampered_subject_fails(self, base_credential):
        tampered = copy.deepcopy(base_credential)
        tampered["credentialSubject"]["skill"] = "blockchain expert"
        assert verify_credential(tampered) is False

    def test_tampered_issuer_fails(self, base_credential):
        tampered = copy.deepcopy(base_credential)
        tampered["issuer"] = "did:techmanity:zFakeIssuer123456789"
        assert verify_credential(tampered) is False

    def test_tampered_issuance_date_fails(self, base_credential):
        tampered = copy.deepcopy(base_credential)
        tampered["issuanceDate"] = "2020-01-01T00:00:00Z"
        assert verify_credential(tampered) is False

    def test_missing_proof_returns_false(self, base_credential):
        no_proof = {k: v for k, v in base_credential.items() if k != "proof"}
        assert verify_credential(no_proof) is False

    def test_wrong_public_key_returns_false(self, base_credential):
        _, wrong_pub = generate_keypair()
        assert verify_credential(base_credential, public_key_bytes=wrong_pub) is False

    def test_corrupted_proof_value_returns_false(self, base_credential):
        corrupted = copy.deepcopy(base_credential)
        corrupted["proof"]["proofValue"] = "zCorruptedSignatureXXXXXXXXXXXXXXXXXXXX"
        assert verify_credential(corrupted) is False

    def test_empty_proof_value_returns_false(self, base_credential):
        bad = copy.deepcopy(base_credential)
        bad["proof"]["proofValue"] = ""
        assert verify_credential(bad) is False

    def test_wrong_proof_type_returns_false(self, base_credential):
        bad = copy.deepcopy(base_credential)
        bad["proof"]["type"] = "RsaSignature2018"
        assert verify_credential(bad) is False

    def test_wrong_proof_purpose_returns_false(self, base_credential):
        bad = copy.deepcopy(base_credential)
        bad["proof"]["proofPurpose"] = "authentication"
        assert verify_credential(bad) is False

    def test_missing_proof_value_field_returns_false(self, base_credential):
        bad = copy.deepcopy(base_credential)
        del bad["proof"]["proofValue"]
        assert verify_credential(bad) is False

    def test_verify_returns_bool(self, base_credential):
        result = verify_credential(base_credential)
        assert isinstance(result, bool)


# ============================================================================
# Class 7: Deterministic Signing
# ============================================================================

class TestDeterministicSigning:

    def test_same_inputs_same_signature(self, issuer_did_and_keys):
        """
        Ed25519 is a deterministic signature scheme (RFC 8032 §5.1.6).
        Signing the same message with the same key always produces the
        identical 64-byte signature. This test freezes issuanceDate
        to ensure deterministic credential content.
        """
        iss = issuer_did_and_keys
        fixed_date = "2026-03-14T00:00:00Z"
        vm = f"{iss['did']}#keys-1"

        credential_template = {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential", "TestCredential"],
            "issuer": iss["did"],
            "issuanceDate": fixed_date,
            "credentialSubject": {"id": iss["did"], "name": "Alice"},
        }

        vc1 = sign_credential(
            copy.deepcopy(credential_template), iss["priv"], vm
        )
        vc2 = sign_credential(
            copy.deepcopy(credential_template), iss["priv"], vm
        )

        assert vc1["proof"]["proofValue"] == vc2["proof"]["proofValue"], (
            "Ed25519 signing is deterministic: identical inputs must produce "
            "identical signatures."
        )

    def test_different_claims_different_signature(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        fixed_date = "2026-03-14T00:00:00Z"
        vm = f"{iss['did']}#keys-1"

        c1 = {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential"],
            "issuer": iss["did"],
            "issuanceDate": fixed_date,
            "credentialSubject": {"id": iss["did"], "name": "Alice"},
        }
        c2 = {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "type": ["VerifiableCredential"],
            "issuer": iss["did"],
            "issuanceDate": fixed_date,
            "credentialSubject": {"id": iss["did"], "name": "Bob"},
        }

        vc1 = sign_credential(copy.deepcopy(c1), iss["priv"], vm)
        vc2 = sign_credential(copy.deepcopy(c2), iss["priv"], vm)

        assert vc1["proof"]["proofValue"] != vc2["proof"]["proofValue"]

    def test_canonicalize_is_deterministic(self):
        obj = {"z": 1, "a": 3, "m": 2}
        b1 = _canonicalize(obj)
        b2 = _canonicalize(obj)
        assert b1 == b2

    def test_canonicalize_sorts_keys(self):
        obj = {"z": 1, "a": 3, "m": 2}
        canonical = _canonicalize(obj).decode("utf-8")
        assert canonical.index('"a"') < canonical.index('"m"') < canonical.index('"z"')

    def test_canonicalize_no_whitespace(self):
        obj = {"key": "value"}
        canonical = _canonicalize(obj).decode("utf-8")
        assert " " not in canonical

    def test_canonicalize_returns_bytes(self):
        assert isinstance(_canonicalize({}), bytes)


# ============================================================================
# Class 8: Edge Cases
# ============================================================================

class TestEdgeCases:

    def test_multiple_service_endpoints(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        services = [
            {"id": f"{did}#agent", "type": "TechmanityAgent",
             "serviceEndpoint": "https://agent.example.com"},
            {"id": f"{did}#backup", "type": "BackupService",
             "serviceEndpoint": "https://backup.example.com"},
            {"id": f"{did}#credential", "type": "CredentialStatus",
             "serviceEndpoint": "https://status.example.com"},
        ]
        doc = create_did_document(did, pub, service_endpoints=services)
        assert len(doc["service"]) == 3
        types = [s["type"] for s in doc["service"]]
        assert "TechmanityAgent" in types
        assert "BackupService" in types
        assert "CredentialStatus" in types

    def test_recovery_key_different_from_primary(self):
        _, pub = generate_keypair()
        _, recovery_pub = generate_keypair()
        assert pub != recovery_pub
        did = generate_did(pub)
        doc = create_did_document(did, pub, recovery_key_bytes=recovery_pub)
        primary_mb = doc["verificationMethod"][0]["publicKeyMultibase"]
        recovery_mb = doc["verificationMethod"][1]["publicKeyMultibase"]
        assert primary_mb != recovery_mb

    def test_credential_with_nested_claims(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        claims = {
            "profile": {
                "name": "Alice",
                "institution": "Techmanity Foundation",
                "role": "Founder",
            },
            "contributions": ["TIP v9.0", "Rahmn Standard", "WEBBOTICS"],
        }
        vc = issue_credential(iss["did"], claims, iss["priv"], iss["did"])
        assert verify_credential(vc) is True

    def test_credential_with_empty_claims_verifies(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        vc = issue_credential(iss["did"], {}, iss["priv"], iss["did"])
        assert verify_credential(vc) is True

    def test_cross_issuer_verification_fails(self):
        """A credential issued by one key cannot be verified with another."""
        priv1, pub1 = generate_keypair()
        _, pub2 = generate_keypair()
        did1 = generate_did(pub1)
        vc = issue_credential(did1, {"name": "Alice"}, priv1, did1)
        assert verify_credential(vc, public_key_bytes=pub2) is False

    def test_all_academic_credential_types_accepted(self, issuer_did_and_keys):
        iss = issuer_did_and_keys
        for ctype in [
            "GitHubAccountCredential",
            "AcademicDegreeCredential",
            "EmploymentCredential",
            "TipDeveloperCredential",
            "ContributionRecord",
        ]:
            vc = issue_credential(iss["did"], {}, iss["priv"], iss["did"],
                                  credential_type=ctype)
            assert ctype in vc["type"]
            assert verify_credential(vc) is True

    def test_did_document_json_round_trip(self, keypair):
        _, pub = keypair
        did = generate_did(pub)
        doc = create_did_document(did, pub)
        json_str = json.dumps(doc)
        parsed = json.loads(json_str)
        assert parsed["id"] == did
        assert len(parsed["verificationMethod"]) == 1

    def test_sign_credential_replaces_existing_proof(self, issuer_did_and_keys):
        """Re-signing a credential replaces the old proof, not appends."""
        iss = issuer_did_and_keys
        vc = issue_credential(iss["did"], {"x": 1}, iss["priv"], iss["did"])
        assert "proof" in vc
        resigned = sign_credential(vc, iss["priv"], f"{iss['did']}#keys-1")
        assert isinstance(resigned["proof"], dict)
        assert "proof" not in resigned.get("proof", {})  # no nested proof


# ============================================================================
# Class 9: Failure Modes
# ============================================================================

class TestFailureModes:

    def test_verify_empty_dict_returns_false(self):
        assert verify_credential({}) is False

    def test_verify_none_proof_returns_false(self):
        vc = {
            "type": ["VerifiableCredential"],
            "issuer": "did:techmanity:z6Mk123",
            "credentialSubject": {"id": "did:techmanity:z6Mk123"},
            "proof": None,
        }
        assert verify_credential(vc) is False

    def test_verify_non_base58_proof_value_returns_false(self):
        vc = {
            "type": ["VerifiableCredential"],
            "issuer": "did:techmanity:z6Mk123",
            "issuanceDate": "2026-01-01T00:00:00Z",
            "credentialSubject": {"id": "did:techmanity:z6Mk123"},
            "proof": {
                "type": "Ed25519Signature2020",
                "created": "2026-01-01T00:00:00Z",
                "verificationMethod": "did:techmanity:z6Mk123#keys-1",
                "proofPurpose": "assertionMethod",
                "proofValue": "not_a_valid_signature_at_all",
            },
        }
        assert verify_credential(vc) is False

    def test_resolve_did_with_invalid_base58_raises(self):
        bad_did = "did:techmanity:z0OIlInvalidChars"
        with pytest.raises(ValueError):
            resolve_did(bad_did)

    def test_generate_keypair_uniqueness_at_scale(self):
        """Generate 20 keypairs and verify all DIDs are unique."""
        dids = set()
        for _ in range(20):
            _, pub = generate_keypair()
            dids.add(generate_did(pub))
        assert len(dids) == 20

    def test_wrong_length_public_key_raises_in_multibase(self):
        with pytest.raises(ValueError):
            public_key_to_multibase(b"\x00" * 33)

    def test_from_multibase_rejects_short_decoded_key(self):
        # Encode 16 bytes (not 32) with 'z' prefix
        short = "z" + _base58_encode(b"\x01" * 16)
        with pytest.raises(ValueError, match="32 bytes"):
            public_key_from_multibase(short)
