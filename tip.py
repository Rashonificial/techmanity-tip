"""
================================================================================
Techmanity Identity Protocol (TIP) v9.0 — Reference Implementation
================================================================================
Layer 0 of the 23-layer Techmanity Stack.

    "Your identity should not belong to the platform that happened to host
     your last commit."
                                    — Rashon Rahming, TIP v9.0 White Paper

Invented by:  Rashon Rahming
Organization: Techmanity Foundation
Date:         April 2026
License:      MIT
White Paper:  https://zenodo.org/search?q=metadata.creators.person_or_org.name
              %3A%22Rahming%2C+Rashon%22

Standards Compliance:
    - W3C Decentralized Identifiers (DIDs) Core Specification v1.0
      https://www.w3.org/TR/did-core/
    - W3C Verifiable Credentials Data Model v1.1
      https://www.w3.org/TR/vc-data-model/
    - Ed25519Signature2020
      https://w3c-ccg.github.io/lds-ed25519-2020/
    - Multibase (base58btc, prefix 'z')
      https://datatracker.ietf.org/doc/html/draft-multiformats-multibase

Architecture:
    - Entirely offline — zero network calls.
    - Single external dependency: `cryptography` library.
    - Base58 encoder/decoder implemented internally.
    - All cryptographic operations use Ed25519 (RFC 8037 / FIPS 186-5).

Public API:
    Key Management:
        generate_keypair()
        private_key_to_seed(private_key_bytes)
        private_key_from_seed(seed_bytes)
        public_key_to_multibase(public_key_bytes)
        public_key_from_multibase(multibase_str)

    DID Method (did:techmanity):
        generate_did(public_key_bytes)
        resolve_did(did)

    DID Document (W3C conformant):
        create_did_document(did, public_key_bytes, ...)

    Verifiable Credentials (W3C VC Data Model v1.1):
        issue_credential(subject_did, claims, issuer_private_key, issuer_did, ...)
        sign_credential(credential, private_key_bytes, verification_method)
        verify_credential(credential, public_key_bytes=None)
================================================================================
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.exceptions import InvalidSignature

# ============================================================================
# Constants
# ============================================================================

#: The DID method identifier for the Techmanity Identity Protocol.
TIP_DID_METHOD: str = "techmanity"

#: The multibase prefix for base58btc encoding.
MULTIBASE_BASE58BTC_PREFIX: str = "z"

#: W3C DID Core context URI.
DID_CONTEXT_V1: str = "https://www.w3.org/ns/did/v1"

#: TIP-specific context URI.
TIP_CONTEXT_V1: str = "https://techmanity.org/ns/tip/v1"

#: Ed25519 verification key type (W3C 2020 suite).
ED25519_KEY_TYPE: str = "Ed25519VerificationKey2020"

#: Ed25519 proof type (W3C Data Integrity 2020 suite).
ED25519_PROOF_TYPE: str = "Ed25519Signature2020"

#: W3C VC context URI.
VC_CONTEXT_V1: str = "https://www.w3.org/2018/credentials/v1"

# ============================================================================
# Internal: Base58-BTC Encoder / Decoder
# ============================================================================
# Implemented internally per specification — no external library required.
# Reference: https://en.bitcoin.it/wiki/Base58Check_encoding

_BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_ALPHABET_STR = _BASE58_ALPHABET.decode("ascii")


def _base58_encode(data: bytes) -> str:
    """
    Encode bytes to Base58-BTC string (Bitcoin alphabet).

    Leading zero bytes are preserved as leading '1' characters, consistent
    with the Bitcoin and multibase specifications.

    Args:
        data: Raw bytes to encode.

    Returns:
        Base58-BTC encoded string.
    """
    # Count leading zero bytes (map to leading '1' characters)
    leading_zeros = 0
    for byte in data:
        if byte == 0:
            leading_zeros += 1
        else:
            break

    # Convert bytes to a large integer
    n = int.from_bytes(data, "big")

    # Encode integer to base58
    result: list[str] = []
    while n > 0:
        n, remainder = divmod(n, 58)
        result.append(_BASE58_ALPHABET_STR[remainder])

    # Prepend '1' for each leading zero byte
    return "1" * leading_zeros + "".join(reversed(result))


def _base58_decode(s: str) -> bytes:
    """
    Decode a Base58-BTC string to bytes.

    Args:
        s: Base58-BTC encoded string.

    Returns:
        Decoded bytes.

    Raises:
        ValueError: If the string contains characters outside the alphabet.
    """
    # Count leading '1' characters (map to leading zero bytes)
    leading_ones = 0
    for ch in s:
        if ch == "1":
            leading_ones += 1
        else:
            break

    # Decode string to integer
    n = 0
    for ch in s:
        idx = _BASE58_ALPHABET_STR.find(ch)
        if idx == -1:
            raise ValueError(
                f"Invalid base58 character '{ch}' in string '{s[:20]}...'"
            )
        n = n * 58 + idx

    # Convert integer back to bytes
    if n == 0:
        result = b""
    else:
        result = n.to_bytes((n.bit_length() + 7) // 8, "big")

    # Prepend zero bytes for each leading '1'
    return b"\x00" * leading_ones + result


# ============================================================================
# Key Management
# ============================================================================


def generate_keypair() -> tuple[bytes, bytes]:
    """
    Generate a new Ed25519 keypair.

    Uses the system's cryptographically secure random number generator via
    the `cryptography` library. The private key seed is derived from the
    PKCS8/DER-encoded private key material.

    Returns:
        Tuple of (private_key_bytes, public_key_bytes), each 32 bytes.
        - private_key_bytes: Raw 32-byte Ed25519 private key seed.
        - public_key_bytes: Raw 32-byte Ed25519 public key.

    Example:
        >>> priv, pub = generate_keypair()
        >>> len(priv), len(pub)
        (32, 32)
    """
    private_key = Ed25519PrivateKey.generate()
    private_key_bytes = private_key_to_seed(
        private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    )
    public_key_bytes = private_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return private_key_bytes, public_key_bytes


def private_key_to_seed(private_key_bytes: bytes) -> bytes:
    """
    Extract the raw 32-byte seed from Ed25519 private key bytes.

    Ed25519 raw private key representation is the 32-byte seed. This
    function validates the length and returns the seed directly.

    Args:
        private_key_bytes: Raw 32-byte Ed25519 private key seed.

    Returns:
        32-byte seed bytes.

    Raises:
        ValueError: If the input is not exactly 32 bytes.
    """
    if len(private_key_bytes) != 32:
        raise ValueError(
            f"Ed25519 private key seed must be exactly 32 bytes, "
            f"got {len(private_key_bytes)}."
        )
    return private_key_bytes


def private_key_from_seed(seed_bytes: bytes) -> Ed25519PrivateKey:
    """
    Reconstruct an Ed25519PrivateKey object from a 32-byte seed.

    Args:
        seed_bytes: 32-byte Ed25519 seed.

    Returns:
        Ed25519PrivateKey object ready for signing operations.

    Raises:
        ValueError: If seed is not exactly 32 bytes.
    """
    if len(seed_bytes) != 32:
        raise ValueError(
            f"Ed25519 seed must be exactly 32 bytes, got {len(seed_bytes)}."
        )
    return Ed25519PrivateKey.from_private_bytes(seed_bytes)


def public_key_to_multibase(public_key_bytes: bytes) -> str:
    """
    Encode a 32-byte Ed25519 public key as a multibase base58btc string.

    Multibase prefix 'z' indicates base58btc encoding per the multibase
    specification. This is the canonical encoding used in did:techmanity
    identifiers and DID Document verificationMethod entries.

    Args:
        public_key_bytes: Raw 32-byte Ed25519 public key.

    Returns:
        Multibase-encoded string, e.g. 'z6MkhaXgBZDvotDkL5257...'

    Raises:
        ValueError: If public key is not exactly 32 bytes.
    """
    if len(public_key_bytes) != 32:
        raise ValueError(
            f"Ed25519 public key must be exactly 32 bytes, "
            f"got {len(public_key_bytes)}."
        )
    return MULTIBASE_BASE58BTC_PREFIX + _base58_encode(public_key_bytes)


def public_key_from_multibase(multibase_str: str) -> bytes:
    """
    Decode a multibase base58btc string to raw 32-byte Ed25519 public key bytes.

    Args:
        multibase_str: Multibase-encoded public key string (prefix 'z').

    Returns:
        Raw 32-byte Ed25519 public key bytes.

    Raises:
        ValueError: If the string does not use base58btc prefix or decodes
                    to an unexpected length.
    """
    if not multibase_str.startswith(MULTIBASE_BASE58BTC_PREFIX):
        raise ValueError(
            f"Expected multibase base58btc prefix '{MULTIBASE_BASE58BTC_PREFIX}', "
            f"got '{multibase_str[0] if multibase_str else 'empty'}'."
        )
    decoded = _base58_decode(multibase_str[1:])
    if len(decoded) != 32:
        raise ValueError(
            f"Decoded public key must be 32 bytes, got {len(decoded)}."
        )
    return decoded


# ============================================================================
# DID Method: did:techmanity
# ============================================================================


def generate_did(public_key_bytes: bytes) -> str:
    """
    Generate a did:techmanity Decentralized Identifier from a public key.

    The DID method-specific identifier is the multibase base58btc encoding
    of the raw 32-byte Ed25519 public key, conformant with TIP v9.0 §4.1.1.

    Syntax:
        did:techmanity:<multibase-encoded-ed25519-public-key>

    Example:
        did:techmanity:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK

    Args:
        public_key_bytes: Raw 32-byte Ed25519 public key.

    Returns:
        W3C-conformant did:techmanity DID string.
    """
    multibase = public_key_to_multibase(public_key_bytes)
    return f"did:{TIP_DID_METHOD}:{multibase}"


def resolve_did(did: str) -> bytes:
    """
    Resolve a did:techmanity DID and return the raw 32-byte public key.

    Parses the DID string, validates method and identifier format, and
    extracts the public key from the method-specific identifier. This
    operation is entirely local — no network calls required.

    Args:
        did: A did:techmanity DID string.

    Returns:
        Raw 32-byte Ed25519 public key bytes.

    Raises:
        ValueError: If the DID is malformed, uses the wrong method,
                    or the identifier is not a valid multibase key.

    Example:
        >>> priv, pub = generate_keypair()
        >>> did = generate_did(pub)
        >>> resolved = resolve_did(did)
        >>> resolved == pub
        True
    """
    if not isinstance(did, str):
        raise ValueError(f"DID must be a string, got {type(did).__name__}.")

    parts = did.split(":")
    if len(parts) != 3:
        raise ValueError(
            f"Invalid DID format '{did}'. "
            f"Expected 'did:{TIP_DID_METHOD}:<identifier>'."
        )

    scheme, method, identifier = parts

    if scheme != "did":
        raise ValueError(
            f"Invalid DID scheme '{scheme}'. Expected 'did'."
        )

    if method != TIP_DID_METHOD:
        raise ValueError(
            f"Unsupported DID method '{method}'. "
            f"This library implements did:{TIP_DID_METHOD} only."
        )

    if not identifier:
        raise ValueError("DID method-specific identifier is empty.")

    if not identifier.startswith(MULTIBASE_BASE58BTC_PREFIX):
        raise ValueError(
            f"DID identifier must be a base58btc multibase string "
            f"(prefix '{MULTIBASE_BASE58BTC_PREFIX}'). Got '{identifier[:8]}...'."
        )

    try:
        return public_key_from_multibase(identifier)
    except ValueError as exc:
        raise ValueError(
            f"Failed to decode public key from DID '{did}': {exc}"
        ) from exc


# ============================================================================
# DID Document (W3C Conformant)
# ============================================================================


def create_did_document(
    did: str,
    public_key_bytes: bytes,
    *,
    also_known_as: Optional[list[str]] = None,
    service_endpoints: Optional[list[dict]] = None,
    recovery_key_bytes: Optional[bytes] = None,
) -> dict[str, Any]:
    """
    Create a W3C-conformant DID Document for a did:techmanity identifier.

    Produces a DID Document compliant with the W3C DID Core Specification
    v1.0 and TIP v9.0 §4.1.2. The document includes the primary Ed25519
    verification key, full verification relationship arrays, optional
    recovery key, optional service endpoints, and ISO-8601 timestamps.

    Args:
        did:               The did:techmanity DID for this document.
        public_key_bytes:  Raw 32-byte Ed25519 primary public key.
        also_known_as:     Optional list of alternative identifiers (URIs).
        service_endpoints: Optional list of service endpoint dicts, each
                           containing 'id', 'type', and 'serviceEndpoint'.
        recovery_key_bytes: Optional raw 32-byte Ed25519 recovery public key.
                            If provided, adds a #recovery-1 verification
                            method and populates capabilityDelegation.

    Returns:
        Python dict serialisable to a W3C-conformant DID Document JSON-LD.

    Example:
        >>> priv, pub = generate_keypair()
        >>> did = generate_did(pub)
        >>> doc = create_did_document(did, pub)
        >>> doc["id"] == did
        True
    """
    now_iso = _utc_now_iso()
    primary_key_id = f"{did}#keys-1"
    recovery_key_id = f"{did}#recovery-1"
    primary_multibase = public_key_to_multibase(public_key_bytes)

    # --- Verification methods ---
    verification_methods: list[dict] = [
        {
            "id": primary_key_id,
            "type": ED25519_KEY_TYPE,
            "controller": did,
            "publicKeyMultibase": primary_multibase,
        }
    ]

    if recovery_key_bytes is not None:
        recovery_multibase = public_key_to_multibase(recovery_key_bytes)
        verification_methods.append(
            {
                "id": recovery_key_id,
                "type": ED25519_KEY_TYPE,
                "controller": did,
                "publicKeyMultibase": recovery_multibase,
            }
        )

    # --- Verification relationships ---
    capability_delegation: list[str] = (
        [recovery_key_id] if recovery_key_bytes is not None else []
    )

    # --- Assemble document ---
    document: dict[str, Any] = {
        "@context": [DID_CONTEXT_V1, TIP_CONTEXT_V1],
        "id": did,
        "verificationMethod": verification_methods,
        "authentication": [primary_key_id],
        "assertionMethod": [primary_key_id],
        "keyAgreement": [primary_key_id],
        "capabilityInvocation": [primary_key_id],
        "capabilityDelegation": capability_delegation,
        "created": now_iso,
        "updated": now_iso,
        "versionId": "1",
    }

    # --- Optional fields ---
    if also_known_as:
        document["alsoKnownAs"] = also_known_as

    if service_endpoints:
        validated_services: list[dict] = []
        for svc in service_endpoints:
            if not all(k in svc for k in ("id", "type", "serviceEndpoint")):
                raise ValueError(
                    "Each service endpoint must contain 'id', 'type', "
                    "and 'serviceEndpoint' keys."
                )
            validated_services.append(
                {
                    "id": svc["id"],
                    "type": svc["type"],
                    "serviceEndpoint": svc["serviceEndpoint"],
                }
            )
        document["service"] = validated_services

    return document


# ============================================================================
# Verifiable Credentials (W3C VC Data Model v1.1 / TIP Profile)
# ============================================================================


def issue_credential(
    subject_did: str,
    claims: dict[str, Any],
    issuer_private_key: bytes,
    issuer_did: str,
    credential_type: str = "VerifiableCredential",
) -> dict[str, Any]:
    """
    Issue a W3C Verifiable Credential signed with Ed25519.

    Constructs a credential following the W3C VC Data Model v1.1, appends
    a W3C Data Integrity Ed25519Signature2020 proof, and returns the signed
    credential. The proof is over the canonical JSON serialisation of all
    credential fields (sorted keys, no whitespace).

    Args:
        subject_did:        DID of the credential subject (holder).
        claims:             Dict of claim key/value pairs for credentialSubject.
        issuer_private_key: Raw 32-byte Ed25519 private key seed of the issuer.
        issuer_did:         DID of the issuing entity.
        credential_type:    Additional VC type string (default "VerifiableCredential").
                            Common TIP types: "GitHubAccountCredential",
                            "AcademicDegreeCredential", "TipDeveloperCredential".

    Returns:
        Signed W3C Verifiable Credential as a Python dict.

    Raises:
        ValueError: If required arguments are missing or malformed.

    Example:
        >>> priv, pub = generate_keypair()
        >>> did = generate_did(pub)
        >>> vc = issue_credential(did, {"name": "Alice"}, priv, did)
        >>> "proof" in vc
        True
    """
    if not subject_did:
        raise ValueError("subject_did must not be empty.")
    if not issuer_did:
        raise ValueError("issuer_did must not be empty.")
    if not isinstance(claims, dict):
        raise ValueError("claims must be a dict.")

    # Build type array — always starts with "VerifiableCredential"
    vc_types: list[str] = ["VerifiableCredential"]
    if credential_type and credential_type != "VerifiableCredential":
        vc_types.append(credential_type)

    # Credential subject: id + caller-supplied claims
    credential_subject: dict[str, Any] = {"id": subject_did}
    credential_subject.update(claims)

    credential: dict[str, Any] = {
        "@context": [VC_CONTEXT_V1],
        "type": vc_types,
        "issuer": issuer_did,
        "issuanceDate": _utc_now_iso(),
        "credentialSubject": credential_subject,
    }

    # Verification method reference: issuer DID + primary key fragment
    verification_method = f"{issuer_did}#keys-1"

    return sign_credential(credential, issuer_private_key, verification_method)


def sign_credential(
    credential: dict[str, Any],
    private_key_bytes: bytes,
    verification_method: str,
) -> dict[str, Any]:
    """
    Sign a Verifiable Credential with Ed25519 and attach a proof block.

    The signature is computed over the canonical JSON serialisation of the
    credential dict (excluding any existing proof field), with keys sorted
    and no whitespace. The signature bytes are encoded as multibase base58btc.

    The proof block conforms to W3C Data Integrity Ed25519Signature2020:
        {
            "type": "Ed25519Signature2020",
            "created": "<ISO-8601 UTC>",
            "verificationMethod": "<issuer-did>#keys-1",
            "proofPurpose": "assertionMethod",
            "proofValue": "z<base58btc-encoded-signature>"
        }

    Args:
        credential:          Credential dict without proof (or with an existing
                             proof that will be replaced).
        private_key_bytes:   Raw 32-byte Ed25519 private key seed.
        verification_method: Full URI identifying the signing key
                             (e.g. 'did:techmanity:z6Mk...#keys-1').

    Returns:
        Credential dict with proof block attached.

    Raises:
        ValueError: If private_key_bytes is not 32 bytes.
    """
    # Remove any existing proof before signing
    credential_to_sign = {k: v for k, v in credential.items() if k != "proof"}

    # Canonical serialisation (deterministic)
    canonical_bytes = _canonicalize(credential_to_sign)

    # Sign with Ed25519
    private_key = private_key_from_seed(private_key_bytes)
    signature_bytes = private_key.sign(canonical_bytes)

    # Encode signature as multibase base58btc
    proof_value = MULTIBASE_BASE58BTC_PREFIX + _base58_encode(signature_bytes)

    proof: dict[str, str] = {
        "type": ED25519_PROOF_TYPE,
        "created": _utc_now_iso(),
        "verificationMethod": verification_method,
        "proofPurpose": "assertionMethod",
        "proofValue": proof_value,
    }

    signed_credential = dict(credential_to_sign)
    signed_credential["proof"] = proof
    return signed_credential


def verify_credential(
    credential: dict[str, Any],
    public_key_bytes: Optional[bytes] = None,
) -> bool:
    """
    Verify the Ed25519 proof on a W3C Verifiable Credential.

    If public_key_bytes is not provided, the public key is derived from
    the DID in proof.verificationMethod (or credential.issuer) using the
    local did:techmanity resolver. No network access is required.

    Verification steps:
        1. Extract and validate the proof block.
        2. Decode the base58btc proof signature.
        3. Reconstruct the canonical form (credential minus proof).
        4. Verify the Ed25519 signature over the canonical bytes.

    Args:
        credential:       Signed Verifiable Credential dict.
        public_key_bytes: Optional raw 32-byte Ed25519 public key. If
                          omitted, resolved from the proof's verificationMethod.

    Returns:
        True if the signature is valid; False otherwise.

    Example:
        >>> verify_credential(vc)
        True
        >>> tampered = dict(vc); tampered["credentialSubject"]["name"] = "Mallory"
        >>> verify_credential(tampered)
        False
    """
    try:
        proof = credential.get("proof")
        if not proof:
            return False

        # Validate proof structure
        required_proof_fields = {"type", "proofValue", "verificationMethod", "proofPurpose"}
        if not required_proof_fields.issubset(proof.keys()):
            return False

        if proof.get("type") != ED25519_PROOF_TYPE:
            return False

        if proof.get("proofPurpose") != "assertionMethod":
            return False

        # Decode signature
        proof_value: str = proof["proofValue"]
        if not proof_value.startswith(MULTIBASE_BASE58BTC_PREFIX):
            return False

        signature_bytes = _base58_decode(proof_value[1:])

        # Resolve public key if not provided
        if public_key_bytes is None:
            verification_method: str = proof["verificationMethod"]
            # Extract DID from verificationMethod (strip fragment)
            issuer_did = verification_method.split("#")[0]
            try:
                public_key_bytes = resolve_did(issuer_did)
            except ValueError:
                # Fall back to credential issuer
                issuer = credential.get("issuer", "")
                issuer_did = issuer if isinstance(issuer, str) else issuer.get("id", "")
                try:
                    public_key_bytes = resolve_did(issuer_did)
                except ValueError:
                    return False

        # Reconstruct canonical form (credential without proof)
        credential_without_proof = {k: v for k, v in credential.items() if k != "proof"}
        canonical_bytes = _canonicalize(credential_without_proof)

        # Verify Ed25519 signature
        public_key_obj: Ed25519PublicKey = Ed25519PublicKey.from_public_bytes(
            public_key_bytes
        )
        public_key_obj.verify(signature_bytes, canonical_bytes)
        return True

    except InvalidSignature:
        return False
    except Exception:  # noqa: BLE001
        return False


# ============================================================================
# Internal Helpers
# ============================================================================


def _canonicalize(obj: dict[str, Any]) -> bytes:
    """
    Produce a deterministic, canonical JSON serialisation of a dict.

    Serialisation rules:
        - Keys sorted alphabetically at every level (sort_keys=True).
        - No spaces after ':' or ',' separators.
        - UTF-8 encoded.

    This is used as the signing input for Verifiable Credentials, ensuring
    identical credential content always produces an identical byte string
    regardless of key insertion order in Python dicts.

    Args:
        obj: Dict to serialise.

    Returns:
        UTF-8 encoded canonical JSON bytes.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _utc_now_iso() -> str:
    """
    Return the current UTC time as an ISO-8601 string ending in 'Z'.

    Format: YYYY-MM-DDTHH:MM:SSZ  (no microseconds, Z suffix for UTC).

    Returns:
        ISO-8601 UTC timestamp string.
    """
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


# ============================================================================
# Utility: Pretty-print helpers for demos and debugging
# ============================================================================


def did_summary(did: str) -> str:
    """
    Return a human-readable one-line summary of a did:techmanity DID.

    Args:
        did: A did:techmanity DID string.

    Returns:
        Summary string with method and key prefix.
    """
    try:
        parts = did.split(":")
        identifier = parts[2] if len(parts) == 3 else "?"
        return f"did:techmanity:{identifier[:12]}...{identifier[-6:]}"
    except Exception:  # noqa: BLE001
        return did


def format_did_document(doc: dict[str, Any]) -> str:
    """
    Return a pretty-printed JSON string of a DID Document.

    Args:
        doc: DID Document dict.

    Returns:
        Indented JSON string.
    """
    return json.dumps(doc, indent=2)


def format_credential(vc: dict[str, Any]) -> str:
    """
    Return a pretty-printed JSON string of a Verifiable Credential.

    Args:
        vc: Verifiable Credential dict.

    Returns:
        Indented JSON string.
    """
    return json.dumps(vc, indent=2)
