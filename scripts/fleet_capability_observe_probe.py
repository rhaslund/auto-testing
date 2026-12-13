#!/usr/bin/env python3
"""Fleet Capability Protocol PR #9973 observe-only handshake, ledger schema, and live non-interference probe.

Covers RustFS PR #9973 (`rustfs/rustfs#9973`, `rustfs/backlog#3444` PR 1):
- FCAP-101: Observe-only `x-rustfs-rpc-capability-bitset` (`v1:<16-hex-reader>:<16-hex-writer>`)
  and `x-rustfs-rpc-capability-bitset-proof` wire-format / HMAC-SHA256 verification, `1.0.x`
  missing-header compatibility (`Unsupported` without RPC error), and `ClusterCapabilityManifest`
  schema-v1 + monotonic CAS transition invariants (including Copilot review fixes #discussion_r4812502933
  and #discussion_r4812502980 and A4 reversibility).
- FCAP-102: Live cluster non-interference probe verifying S3 CRUD, Admin v3, and health
  endpoints experience zero behavior change and zero connection drops when unsolicited,
  malformed, unknown-version, partial, or duplicate capability headers are present.
- FCAP-103: Persistent HTTP keep-alive connection resilience across interleaved clean,
  `1.0.x`-style, malformed, partial, and duplicate capability headers.

Standard library only (Python 3.9+).
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence
import urllib.parse
import uuid

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    EndpointUnavailable,
    SigV4Client,
    require_status,
    run_case_suite,
    sha256_hex,
    unique_bucket,
)


# ---------------------------------------------------------------------------
# Protocol & Ledger Constants (rustfs/rustfs#9973)
# ---------------------------------------------------------------------------

CLUSTER_CAPABILITIES_META_PATH = "cluster-capabilities.json"
CLUSTER_CAPABILITIES_SCHEMA_VERSION = 1

# Group A: write-format and protocol capability bits
CAP_SHARD_INTEGRITY_READ_REPAIR_V1 = 1 << 0
CAP_SHARD_INTEGRITY_WRITE_V1 = 1 << 1
CAP_MULTIPART_SEGMENT_NONCE_READ_V1 = 1 << 2
CAP_MULTIPART_SEGMENT_NONCE_WRITE_V1 = 1 << 3
CAP_KMS_ENVELOPE_AAD_READ_V1 = 1 << 4
CAP_KMS_ENVELOPE_AAD_WRITE_V1 = 1 << 5
CAP_RPC_BODY_DIGEST_SIGN_V1 = 1 << 6
CAP_RPC_BODY_DIGEST_STRICT_V1 = 1 << 7  # A4: reversible transport strictness

# Group B: fresh-cluster security posture bits
CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK = 1 << 16
CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT = 1 << 17
CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY = 1 << 18

PERSISTENT_FORMAT_WRITE_MASK = (
    CAP_SHARD_INTEGRITY_WRITE_V1
    | CAP_MULTIPART_SEGMENT_NONCE_WRITE_V1
    | CAP_KMS_ENVELOPE_AAD_WRITE_V1
)
FRESH_DEFAULT_ACTIVATED_MASK = (
    PERSISTENT_FORMAT_WRITE_MASK
    | CAP_RPC_BODY_DIGEST_STRICT_V1
    | CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK
    | CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT
)
LOCAL_SUPPORTED_READER_MASK = (
    CAP_SHARD_INTEGRITY_READ_REPAIR_V1
    | CAP_MULTIPART_SEGMENT_NONCE_READ_V1
    | CAP_KMS_ENVELOPE_AAD_READ_V1
    | CAP_RPC_BODY_DIGEST_SIGN_V1
)
ACTIVATABLE_V1_MASK = (
    PERSISTENT_FORMAT_WRITE_MASK
    | CAP_RPC_BODY_DIGEST_STRICT_V1
    | CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK
    | CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT
    | CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY
)
KNOWN_V1_MASK = LOCAL_SUPPORTED_READER_MASK | ACTIVATABLE_V1_MASK

# Compile-time pinned values from backlog#3444 Section 4.1
assert PERSISTENT_FORMAT_WRITE_MASK == 42
assert FRESH_DEFAULT_ACTIVATED_MASK == 196_778
assert LOCAL_SUPPORTED_READER_MASK == 85

RPC_CAPABILITY_BITSET_HEADER = "x-rustfs-rpc-capability-bitset"
RPC_CAPABILITY_BITSET_PROOF_HEADER = "x-rustfs-rpc-capability-bitset-proof"
RPC_CAPABILITY_BITSET_VERSION_V1 = 1
RPC_CAPABILITY_BITSET_VERSION_V1_TAG = "v1"
RPC_CAPABILITY_BITSET_PROOF_DOMAIN = b"rustfs-rpc-capability-bitset-proof-v1\0"

VALID_BOOTSTRAP_ORIGINS = frozenset({"fresh", "upgraded"})
VALID_ACTIVATION_TRIGGERS = frozenset({"fresh_bootstrap", "fleet_converged", "manual_env", "kill_switch"})
MANIFEST_FIELDS = frozenset(
    {
        "schema_version",
        "cluster_id",
        "generation",
        "bootstrap_origin",
        "activated_bits",
        "ever_activated_format_bits",
        "min_reader_floor_bits",
        "converged_topology_fingerprint",
        "activated_at_unix",
        "history",
    }
)
HISTORY_ENTRY_FIELDS = frozenset(
    {
        "generation",
        "trigger",
        "added_bits",
        "topology_fingerprint",
        "timestamp_unix",
    }
)

NIL_UUID = uuid.UUID(int=0)
_LOWER_HEX_DIGITS = frozenset("0123456789abcdef")


class CapabilityProtocolError(ValueError):
    """Fail-closed validation error for RPC capability headers or proofs."""


class ManifestValidationError(ValueError):
    """Fail-closed validation error for ClusterCapabilityManifest schema or transitions."""


@dataclass(frozen=True)
class PeerCapabilityObservation:
    """Result of observe-only peer capability bitset evaluation."""

    status: str  # "Supported" | "Unsupported" | "Rejected"
    boot_epoch: uuid.UUID
    bitset_version: int | None = None
    supported_reader_bits: int | None = None
    active_writer_bits: int | None = None
    error: str | None = None


def required_reader_floor_for_format_bits(format_bits: int) -> int:
    """Compute the minimum reader capability mask required for persistent write bits."""
    floor = 0
    if (format_bits & CAP_SHARD_INTEGRITY_WRITE_V1) == CAP_SHARD_INTEGRITY_WRITE_V1:
        floor |= CAP_SHARD_INTEGRITY_READ_REPAIR_V1
    if (format_bits & CAP_MULTIPART_SEGMENT_NONCE_WRITE_V1) == CAP_MULTIPART_SEGMENT_NONCE_WRITE_V1:
        floor |= CAP_MULTIPART_SEGMENT_NONCE_READ_V1
    if (format_bits & CAP_KMS_ENVELOPE_AAD_WRITE_V1) == CAP_KMS_ENVELOPE_AAD_WRITE_V1:
        floor |= CAP_KMS_ENVELOPE_AAD_READ_V1
    return floor


assert required_reader_floor_for_format_bits(PERSISTENT_FORMAT_WRITE_MASK) == 21


# ---------------------------------------------------------------------------
# Wire-Format Parsing & Authenticated Proof Verification
# ---------------------------------------------------------------------------


def _require_u64(val: int, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 0xFFFFFFFFFFFFFFFF:
        raise CapabilityProtocolError(f"{label} must be an unsigned 64-bit integer, got {val!r}")
    return val


def format_capability_bitset_header(
    bitset_version: int,
    supported_reader_bits: int,
    active_writer_bits: int,
) -> str:
    """Format `v1:<16-hex-reader>:<16-hex-writer>` capability bitset wire header."""
    if bitset_version != RPC_CAPABILITY_BITSET_VERSION_V1:
        raise CapabilityProtocolError(f"Unsupported RPC capability bitset version: {bitset_version!r}")
    reader = _require_u64(supported_reader_bits, "supported_reader_bits")
    writer = _require_u64(active_writer_bits, "active_writer_bits")
    return f"{RPC_CAPABILITY_BITSET_VERSION_V1_TAG}:{reader:016x}:{writer:016x}"


def parse_fixed_lower_hex_u64(raw: str) -> int:
    """Strictly parse a 16-character lowercase hexadecimal 64-bit integer."""
    if not isinstance(raw, str) or len(raw) != 16 or any(ch not in _LOWER_HEX_DIGITS for ch in raw):
        raise CapabilityProtocolError(f"Invalid RPC capability bitset value: {raw!r}")
    return int(raw, 16)


def parse_capability_bitset_header(raw: str) -> tuple[int, int, int]:
    """Strictly parse `x-rustfs-rpc-capability-bitset` (`v1:<16-hex>:<16-hex>`)."""
    if not isinstance(raw, str):
        raise CapabilityProtocolError("Invalid RPC capability bitset value")
    parts = raw.split(":")
    if len(parts) != 3:
        raise CapabilityProtocolError(f"Invalid RPC capability bitset value: {raw!r}")
    version_tag, reader_hex, writer_hex = parts
    if version_tag != RPC_CAPABILITY_BITSET_VERSION_V1_TAG:
        raise CapabilityProtocolError(f"Unsupported RPC capability bitset version: {version_tag!r}")
    reader_bits = parse_fixed_lower_hex_u64(reader_hex)
    writer_bits = parse_fixed_lower_hex_u64(writer_hex)
    return (RPC_CAPABILITY_BITSET_VERSION_V1, reader_bits, writer_bits)


def _compute_capability_bitset_hmac(
    secret: str,
    audience: str,
    challenge: uuid.UUID,
    boot_epoch: uuid.UUID,
    bitset_version: int,
    supported_reader_bits: int,
    active_writer_bits: int,
    topology_fingerprint: str,
) -> bytes:
    if (
        not isinstance(secret, str)
        or not secret
        or not isinstance(audience, str)
        or not audience.strip()
        or not isinstance(challenge, uuid.UUID)
        or challenge == NIL_UUID
        or not isinstance(boot_epoch, uuid.UUID)
        or boot_epoch == NIL_UUID
        or bitset_version != RPC_CAPABILITY_BITSET_VERSION_V1
        or not isinstance(topology_fingerprint, str)
        or not topology_fingerprint.strip()
    ):
        raise CapabilityProtocolError("Invalid RPC capability bitset proof scope")

    reader = _require_u64(supported_reader_bits, "supported_reader_bits")
    writer = _require_u64(active_writer_bits, "active_writer_bits")
    aud_bytes = audience.encode("utf-8")
    topo_bytes = topology_fingerprint.encode("utf-8")

    mac = hmac.new(secret.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(RPC_CAPABILITY_BITSET_PROOF_DOMAIN)
    mac.update(len(aud_bytes).to_bytes(8, "big"))
    mac.update(aud_bytes)
    mac.update(b"|")
    mac.update(challenge.bytes)
    mac.update(b"|")
    mac.update(boot_epoch.bytes)
    mac.update(b"|")
    mac.update(bitset_version.to_bytes(4, "big"))
    mac.update(b"|")
    mac.update(reader.to_bytes(8, "big"))
    mac.update(b"|")
    mac.update(writer.to_bytes(8, "big"))
    mac.update(b"|")
    mac.update(len(topo_bytes).to_bytes(8, "big"))
    mac.update(topo_bytes)
    return mac.digest()


def generate_capability_bitset_proof(
    secret: str,
    audience: str,
    challenge: uuid.UUID,
    boot_epoch: uuid.UUID,
    bitset_version: int,
    supported_reader_bits: int,
    active_writer_bits: int,
    topology_fingerprint: str,
) -> str:
    """Generate the Base64-encoded HMAC-SHA256 `x-rustfs-rpc-capability-bitset-proof`."""
    digest = _compute_capability_bitset_hmac(
        secret=secret,
        audience=audience,
        challenge=challenge,
        boot_epoch=boot_epoch,
        bitset_version=bitset_version,
        supported_reader_bits=supported_reader_bits,
        active_writer_bits=active_writer_bits,
        topology_fingerprint=topology_fingerprint,
    )
    return base64.b64encode(digest).decode("ascii")


def verify_capability_bitset_proof(
    secret: str,
    audience: str,
    challenge: uuid.UUID,
    boot_epoch: uuid.UUID,
    bitset_version: int,
    supported_reader_bits: int,
    active_writer_bits: int,
    topology_fingerprint: str,
    proof: str,
) -> None:
    """Verify `x-rustfs-rpc-capability-bitset-proof` in constant time."""
    if not isinstance(proof, str) or not proof:
        raise CapabilityProtocolError("Invalid RPC capability bitset proof")
    try:
        decoded = base64.b64decode(proof.encode("ascii"), validate=True)
    except Exception as exc:
        raise CapabilityProtocolError("Invalid RPC capability bitset proof encoding") from exc
    expected = _compute_capability_bitset_hmac(
        secret=secret,
        audience=audience,
        challenge=challenge,
        boot_epoch=boot_epoch,
        bitset_version=bitset_version,
        supported_reader_bits=supported_reader_bits,
        active_writer_bits=active_writer_bits,
        topology_fingerprint=topology_fingerprint,
    )
    if not hmac.compare_digest(decoded, expected):
        raise CapabilityProtocolError("RPC capability bitset proof HMAC mismatch")


def _single_optional_header(raw_headers: Sequence[tuple[str, str]], target_name: str, err_label: str) -> str | None:
    target = target_name.lower()
    matches = [v for k, v in raw_headers if k.lower() == target]
    if not matches:
        return None
    if len(matches) > 1:
        raise CapabilityProtocolError(f"Duplicate {err_label} header ({len(matches)} occurrences)")
    return matches[0]


def verify_peer_capability_bitset_headers(
    secret: str,
    audience: str,
    challenge: uuid.UUID,
    boot_epoch: uuid.UUID,
    expected_topology_fingerprint: str,
    raw_headers: Sequence[tuple[str, str]],
) -> PeerCapabilityObservation:
    """Strictly verify peer capability bitset + proof headers (fail closed on malformed/forged)."""
    if (
        not isinstance(audience, str)
        or not audience.strip()
        or not isinstance(challenge, uuid.UUID)
        or challenge == NIL_UUID
        or not isinstance(boot_epoch, uuid.UUID)
        or boot_epoch == NIL_UUID
        or not isinstance(expected_topology_fingerprint, str)
        or not expected_topology_fingerprint.strip()
    ):
        raise CapabilityProtocolError("Invalid RPC capability bitset proof scope")

    bitset_val = _single_optional_header(raw_headers, RPC_CAPABILITY_BITSET_HEADER, "RPC capability bitset")
    proof_val = _single_optional_header(raw_headers, RPC_CAPABILITY_BITSET_PROOF_HEADER, "RPC capability bitset proof")

    if bitset_val is None and proof_val is None:
        return PeerCapabilityObservation(status="Unsupported", boot_epoch=boot_epoch)
    if bitset_val is not None and proof_val is None:
        raise CapabilityProtocolError("Missing RPC capability bitset proof")
    if bitset_val is None and proof_val is not None:
        raise CapabilityProtocolError("Missing RPC capability bitset value")

    assert bitset_val is not None and proof_val is not None
    version, reader_bits, writer_bits = parse_capability_bitset_header(bitset_val)
    verify_capability_bitset_proof(
        secret=secret,
        audience=audience,
        challenge=challenge,
        boot_epoch=boot_epoch,
        bitset_version=version,
        supported_reader_bits=reader_bits,
        active_writer_bits=writer_bits,
        topology_fingerprint=expected_topology_fingerprint,
        proof=proof_val,
    )
    return PeerCapabilityObservation(
        status="Supported",
        boot_epoch=boot_epoch,
        bitset_version=version,
        supported_reader_bits=reader_bits,
        active_writer_bits=writer_bits,
    )


def observe_peer_capability_bitset_headers(
    secret: str,
    audience: str,
    challenge: uuid.UUID,
    boot_epoch: uuid.UUID,
    expected_topology_fingerprint: str,
    raw_headers: Sequence[tuple[str, str]],
) -> PeerCapabilityObservation:
    """Observe-only wrapper (`ReplayScopeChannel` semantics): never raises on rejected peer headers."""
    try:
        return verify_peer_capability_bitset_headers(
            secret=secret,
            audience=audience,
            challenge=challenge,
            boot_epoch=boot_epoch,
            expected_topology_fingerprint=expected_topology_fingerprint,
            raw_headers=raw_headers,
        )
    except CapabilityProtocolError as exc:
        return PeerCapabilityObservation(status="Rejected", boot_epoch=boot_epoch, error=str(exc))


# ---------------------------------------------------------------------------
# ClusterCapabilityManifest Schema-v1 & Transition Validation
# ---------------------------------------------------------------------------


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ManifestValidationError(f"Duplicate JSON key in cluster capability manifest: {k!r}")
        out[k] = v
    return out


def _require_non_bool_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ManifestValidationError(f"{label} must be an unsigned integer, got {value!r}")
    return value


def _require_non_empty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ManifestValidationError(f"{label} must be a non-empty string")
    return value


def new_fresh_manifest(
    cluster_id: str,
    converged_topology_fingerprint: str,
    activated_at_unix: int,
) -> dict[str, Any]:
    """Construct and validate a generation-1 fresh-bootstrap ClusterCapabilityManifest."""
    ever_format = PERSISTENT_FORMAT_WRITE_MASK
    min_reader_floor = required_reader_floor_for_format_bits(ever_format)
    manifest = {
        "schema_version": CLUSTER_CAPABILITIES_SCHEMA_VERSION,
        "cluster_id": cluster_id,
        "generation": 1,
        "bootstrap_origin": "fresh",
        "activated_bits": FRESH_DEFAULT_ACTIVATED_MASK,
        "ever_activated_format_bits": ever_format,
        "min_reader_floor_bits": min_reader_floor,
        "converged_topology_fingerprint": converged_topology_fingerprint,
        "activated_at_unix": activated_at_unix,
        "history": [
            {
                "generation": 1,
                "trigger": "fresh_bootstrap",
                "added_bits": FRESH_DEFAULT_ACTIVATED_MASK,
                "topology_fingerprint": converged_topology_fingerprint,
                "timestamp_unix": activated_at_unix,
            }
        ],
    }
    validate_manifest(manifest)
    return manifest


def parse_and_validate_manifest_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """Strictly deserialize and validate `.rustfs.sys/cluster-capabilities.json` bytes."""
    try:
        text = raw_bytes.decode("utf-8")
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except ManifestValidationError:
        raise
    except Exception as exc:
        raise ManifestValidationError(f"Invalid cluster capability manifest JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise ManifestValidationError("Cluster capability manifest root must be a JSON object")
    if "schema_version" not in doc:
        raise ManifestValidationError("Missing schema_version in cluster capability manifest")
    schema_version = _require_non_bool_int(doc["schema_version"], "schema_version")
    if schema_version != CLUSTER_CAPABILITIES_SCHEMA_VERSION:
        raise ManifestValidationError(
            f"Unsupported cluster capability manifest schema_version {schema_version} "
            f"(supported: {CLUSTER_CAPABILITIES_SCHEMA_VERSION})"
        )
    validate_manifest(doc)
    return doc


def validate_manifest(doc: Mapping[str, Any]) -> None:
    """Validate all single-manifest invariants in fail-closed fashion."""
    if not isinstance(doc, Mapping):
        raise ManifestValidationError("Manifest must be a mapping")
    unknown_top = set(doc.keys()) - MANIFEST_FIELDS
    if unknown_top:
        raise ManifestValidationError(f"Unknown cluster capability manifest fields: {sorted(unknown_top)}")
    missing_top = MANIFEST_FIELDS - set(doc.keys())
    if missing_top:
        raise ManifestValidationError(f"Missing cluster capability manifest fields: {sorted(missing_top)}")

    schema_version = _require_non_bool_int(doc["schema_version"], "schema_version")
    if schema_version != CLUSTER_CAPABILITIES_SCHEMA_VERSION:
        raise ManifestValidationError(f"Unsupported schema_version {schema_version}")

    _require_non_empty_str(doc["cluster_id"], "cluster_id")
    _require_non_empty_str(doc["converged_topology_fingerprint"], "converged_topology_fingerprint")
    generation = _require_non_bool_int(doc["generation"], "generation")
    if generation < 1:
        raise ManifestValidationError(f"generation must be >= 1, found {generation}")

    bootstrap_origin = doc["bootstrap_origin"]
    if bootstrap_origin not in VALID_BOOTSTRAP_ORIGINS:
        raise ManifestValidationError(f"Invalid bootstrap_origin: {bootstrap_origin!r}")

    activated_bits = _require_non_bool_int(doc["activated_bits"], "activated_bits")
    if (activated_bits & ~ACTIVATABLE_V1_MASK) != 0:
        raise ManifestValidationError(f"activated_bits 0x{activated_bits:x} contains unknown/non-activatable bits")

    ever_format = _require_non_bool_int(doc["ever_activated_format_bits"], "ever_activated_format_bits")
    if (ever_format & ~PERSISTENT_FORMAT_WRITE_MASK) != 0:
        raise ManifestValidationError(
            f"ever_activated_format_bits 0x{ever_format:x} contains non-persistent/unknown bits"
        )

    active_persistent = activated_bits & PERSISTENT_FORMAT_WRITE_MASK
    if (ever_format & active_persistent) != active_persistent:
        raise ManifestValidationError(
            f"active persistent format bits 0x{active_persistent:x} missing from ever_activated_format_bits 0x{ever_format:x}"
        )

    min_reader_floor = _require_non_bool_int(doc["min_reader_floor_bits"], "min_reader_floor_bits")
    if (min_reader_floor & ~LOCAL_SUPPORTED_READER_MASK) != 0:
        raise ManifestValidationError(f"min_reader_floor_bits 0x{min_reader_floor:x} contains unknown bits")

    required_floor = required_reader_floor_for_format_bits(ever_format)
    if (min_reader_floor & required_floor) != required_floor:
        raise ManifestValidationError(
            f"min_reader_floor_bits 0x{min_reader_floor:x} missing required floor 0x{required_floor:x}"
        )

    _require_non_bool_int(doc["activated_at_unix"], "activated_at_unix")

    history = doc["history"]
    if not isinstance(history, list):
        raise ManifestValidationError("history must be a list")
    if len(history) != generation:
        raise ManifestValidationError(f"history length {len(history)} does not match generation {generation}")

    historical_added_bits = 0
    for idx, entry in enumerate(history):
        if not isinstance(entry, Mapping):
            raise ManifestValidationError(f"history[{idx}] must be an object")
        unknown_entry = set(entry.keys()) - HISTORY_ENTRY_FIELDS
        if unknown_entry:
            raise ManifestValidationError(f"Unknown history[{idx}] fields: {sorted(unknown_entry)}")
        missing_entry = HISTORY_ENTRY_FIELDS - set(entry.keys())
        if missing_entry:
            raise ManifestValidationError(f"Missing history[{idx}] fields: {sorted(missing_entry)}")

        entry_gen = _require_non_bool_int(entry["generation"], f"history[{idx}].generation")
        if entry_gen != idx + 1:
            raise ManifestValidationError(
                f"history[{idx}].generation {entry_gen} does not match expected {idx + 1}"
            )
        trigger = entry["trigger"]
        if trigger not in VALID_ACTIVATION_TRIGGERS:
            raise ManifestValidationError(f"Invalid history[{idx}].trigger: {trigger!r}")
        added_bits = _require_non_bool_int(entry["added_bits"], f"history[{idx}].added_bits")
        if (added_bits & ~ACTIVATABLE_V1_MASK) != 0:
            raise ManifestValidationError(f"history[{idx}].added_bits 0x{added_bits:x} contains invalid bits")
        _require_non_empty_str(entry["topology_fingerprint"], f"history[{idx}].topology_fingerprint")
        _require_non_bool_int(entry["timestamp_unix"], f"history[{idx}].timestamp_unix")

        if idx == 0:
            if bootstrap_origin == "fresh":
                if trigger != "fresh_bootstrap" or added_bits != FRESH_DEFAULT_ACTIVATED_MASK:
                    raise ManifestValidationError("Fresh bootstrap entry violates provenance")
            else:
                if trigger == "fresh_bootstrap":
                    raise ManifestValidationError("Upgraded manifest cannot use fresh_bootstrap trigger")
        elif trigger == "fresh_bootstrap":
            raise ManifestValidationError("Non-initial history entry cannot use fresh_bootstrap trigger")

        # Copilot review #discussion_r4812502933 invariant: historical persistent format writes must stay in ever_activated_format_bits
        entry_format_bits = added_bits & PERSISTENT_FORMAT_WRITE_MASK
        if (ever_format & entry_format_bits) != entry_format_bits:
            raise ManifestValidationError(
                f"history[{idx}] persistent format bits 0x{entry_format_bits:x} missing from ever_activated_format_bits 0x{ever_format:x}"
            )
        historical_added_bits |= added_bits

    historical_format_bits = historical_added_bits & PERSISTENT_FORMAT_WRITE_MASK
    if (historical_format_bits & ever_format) != ever_format:
        raise ManifestValidationError(
            f"ever_activated_format_bits 0x{ever_format:x} contains bits absent from history 0x{historical_format_bits:x}"
        )
    if (activated_bits & ~historical_added_bits) != 0:
        raise ManifestValidationError(
            f"activated_bits 0x{activated_bits:x} contains bits absent from history 0x{historical_added_bits:x}"
        )
    if history:
        latest_added = history[-1]["added_bits"]
        if (activated_bits & latest_added) != latest_added:
            raise ManifestValidationError(
                f"latest history added_bits 0x{latest_added:x} not active in activated_bits 0x{activated_bits:x}"
            )


def validate_manifest_transition(prev: Mapping[str, Any], nxt: Mapping[str, Any]) -> None:
    """Validate a CAS manifest transition (`prev` -> `next`), enforcing history preservation and A4 reversibility."""
    validate_manifest(prev)
    validate_manifest(nxt)

    if prev["cluster_id"] != nxt["cluster_id"]:
        raise ManifestValidationError("cluster_id mismatch across transition")
    if prev["bootstrap_origin"] != nxt["bootstrap_origin"]:
        raise ManifestValidationError("bootstrap_origin mismatch across transition")
    if nxt["generation"] != prev["generation"] + 1:
        raise ManifestValidationError(
            f"generation transition mismatch: expected {prev['generation'] + 1}, found {nxt['generation']}"
        )

    prev_ever = prev["ever_activated_format_bits"]
    next_ever = nxt["ever_activated_format_bits"]
    if (next_ever & prev_ever) != prev_ever:
        raise ManifestValidationError("ever_activated_format_bits regressed across transition")

    prev_floor = prev["min_reader_floor_bits"]
    next_floor = nxt["min_reader_floor_bits"]
    if (next_floor & prev_floor) != prev_floor:
        raise ManifestValidationError("min_reader_floor_bits regressed across transition")

    expected_ever = prev_ever | (nxt["activated_bits"] & PERSISTENT_FORMAT_WRITE_MASK)
    if next_ever != expected_ever:
        raise ManifestValidationError(
            f"ever_activated_format_bits mismatch: expected 0x{expected_ever:x}, found 0x{next_ever:x}"
        )

    # Copilot review #discussion_r4812502980 invariant: preserve prev.history unchanged and append exact delta
    if nxt["history"][:-1] != prev["history"]:
        raise ManifestValidationError("transition did not preserve previous history entries unchanged")

    new_entry = nxt["history"][-1]
    if new_entry["generation"] != nxt["generation"]:
        raise ManifestValidationError("new history entry generation does not match manifest generation")
    if new_entry["trigger"] == "fresh_bootstrap":
        raise ManifestValidationError("new history entry cannot have fresh_bootstrap trigger")

    expected_added = nxt["activated_bits"] & ~prev["activated_bits"]
    if new_entry["added_bits"] != expected_added:
        raise ManifestValidationError(
            f"new history entry added_bits 0x{new_entry['added_bits']:x} != expected 0x{expected_added:x}"
        )


# ---------------------------------------------------------------------------
# Offline Self-Check Case (FCAP-101) & Live Non-Interference Cases (FCAP-102..103)
# ---------------------------------------------------------------------------


def _assert_raises(exc_type: type[Exception], fn: Any, *args: Any, **kwargs: Any) -> Exception:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise CaseFailed(f"expected {exc_type.__name__} from {fn.__name__}, but call succeeded")


def case_fcap_101(_ctx: SigV4Client | None = None) -> dict[str, Any]:
    """FCAP-101: Verify RPC capability bitset wire-format, HMAC proof, 1.0.x fallback, and ledger CAS invariants."""
    secret = "fcap-101-shared-hmac-secret"
    audience = "node-1:9000"
    challenge = uuid.UUID("11111111-2222-4333-8444-555555555555")
    boot_epoch = uuid.UUID("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
    topology = "topo-fp-sha256-v1"

    # 1. 1.0.x compatibility: omitting headers -> Unsupported with zero error
    obs_legacy = observe_peer_capability_bitset_headers(secret, audience, challenge, boot_epoch, topology, [])
    if obs_legacy.status != "Unsupported" or obs_legacy.boot_epoch != boot_epoch:
        raise CaseFailed(f"expected Unsupported for 1.0.x missing headers, got {obs_legacy}")

    # 2. Valid v1 header + HMAC proof roundtrip
    wire = format_capability_bitset_header(
        RPC_CAPABILITY_BITSET_VERSION_V1,
        LOCAL_SUPPORTED_READER_MASK,
        FRESH_DEFAULT_ACTIVATED_MASK,
    )
    if wire != "v1:0000000000000055:00000000000300aa":
        raise CaseFailed(f"unexpected wire format: {wire!r}")
    proof = generate_capability_bitset_proof(
        secret,
        audience,
        challenge,
        boot_epoch,
        RPC_CAPABILITY_BITSET_VERSION_V1,
        LOCAL_SUPPORTED_READER_MASK,
        FRESH_DEFAULT_ACTIVATED_MASK,
        topology,
    )
    valid_headers = [
        (RPC_CAPABILITY_BITSET_HEADER, wire),
        (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof),
    ]
    obs_ok = observe_peer_capability_bitset_headers(secret, audience, challenge, boot_epoch, topology, valid_headers)
    if (
        obs_ok.status != "Supported"
        or obs_ok.supported_reader_bits != LOCAL_SUPPORTED_READER_MASK
        or obs_ok.active_writer_bits != FRESH_DEFAULT_ACTIVATED_MASK
    ):
        raise CaseFailed(f"expected Supported capability observation, got {obs_ok}")

    # 3. Fail-closed negative wire/proof checks + observe-only non-throwing behavior
    negative_header_sets: list[tuple[str, list[tuple[str, str]]]] = [
        ("missing_proof", [(RPC_CAPABILITY_BITSET_HEADER, wire)]),
        ("missing_bitset", [(RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)]),
        ("duplicate_bitset", [(RPC_CAPABILITY_BITSET_HEADER, wire), (RPC_CAPABILITY_BITSET_HEADER, wire), (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)]),
        ("duplicate_proof", [(RPC_CAPABILITY_BITSET_HEADER, wire), (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof), (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)]),
        ("uppercase_hex", [(RPC_CAPABILITY_BITSET_HEADER, wire.upper()), (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)]),
        ("unknown_version", [(RPC_CAPABILITY_BITSET_HEADER, "v2:0000000000000055:00000000000300aa"), (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)]),
        ("tampered_bits", [(RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:00000000000300ab"), (RPC_CAPABILITY_BITSET_PROOF_HEADER, proof)]),
        ("forged_proof", [(RPC_CAPABILITY_BITSET_HEADER, wire), (RPC_CAPABILITY_BITSET_PROOF_HEADER, "Zm9yZ2Vk")]),
    ]
    for label, hdrs in negative_header_sets:
        _assert_raises(CapabilityProtocolError, verify_peer_capability_bitset_headers, secret, audience, challenge, boot_epoch, topology, hdrs)
        obs_rej = observe_peer_capability_bitset_headers(secret, audience, challenge, boot_epoch, topology, hdrs)
        if obs_rej.status != "Rejected":
            raise CaseFailed(f"observe-only expected Rejected for {label}, got {obs_rej}")

    # Scope mismatch checks (audience, challenge, boot_epoch, topology)
    for scope_label, aud_x, ch_x, ep_x, topo_x in [
        ("wrong_audience", "node-2:9000", challenge, boot_epoch, topology),
        ("wrong_challenge", audience, uuid.UUID("99999999-2222-4333-8444-555555555555"), boot_epoch, topology),
        ("wrong_boot_epoch", audience, challenge, uuid.UUID("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"), topology),
        ("wrong_topology", audience, challenge, boot_epoch, "topo-fp-sha256-other"),
    ]:
        _assert_raises(CapabilityProtocolError, verify_peer_capability_bitset_headers, secret, aud_x, ch_x, ep_x, topo_x, valid_headers)
        if observe_peer_capability_bitset_headers(secret, aud_x, ch_x, ep_x, topo_x, valid_headers).status != "Rejected":
            raise CaseFailed(f"observe-only expected Rejected for {scope_label}")

    # 4. ClusterCapabilityManifest schema-v1 + Copilot review invariants + A4 reversibility
    m1 = new_fresh_manifest("cluster-fcap-101", topology, 1_765_000_000)
    raw_m1 = json.dumps(m1).encode("utf-8")
    parsed_m1 = parse_and_validate_manifest_bytes(raw_m1)
    if parsed_m1 != m1:
        raise CaseFailed("manifest JSON roundtrip mismatch")

    # Reject unknown schema version & unknown fields
    bad_schema = dict(m1, schema_version=2, extra_future_field=True)
    _assert_raises(ManifestValidationError, parse_and_validate_manifest_bytes, json.dumps(bad_schema).encode("utf-8"))
    bad_field = dict(m1, unexpected_field=123)
    _assert_raises(ManifestValidationError, parse_and_validate_manifest_bytes, json.dumps(bad_field).encode("utf-8"))

    # #discussion_r4812502933: cleared activated/ever_activated/min_reader_floor with fresh bootstrap history must fail
    cleared = dict(m1, activated_bits=0, ever_activated_format_bits=0, min_reader_floor_bits=0)
    _assert_raises(ManifestValidationError, validate_manifest, cleared)

    # A4 reversibility: KillSwitch disables CAP_RPC_BODY_DIGEST_STRICT_V1 without changing ever_activated_format_bits
    m2 = json.loads(raw_m1)
    m2["generation"] = 2
    m2["activated_bits"] = FRESH_DEFAULT_ACTIVATED_MASK & ~CAP_RPC_BODY_DIGEST_STRICT_V1
    m2["history"].append(
        {
            "generation": 2,
            "trigger": "kill_switch",
            "added_bits": 0,
            "topology_fingerprint": topology,
            "timestamp_unix": 1_765_000_010,
        }
    )
    validate_manifest_transition(m1, m2)

    m3 = json.loads(json.dumps(m2))
    m3["generation"] = 3
    m3["activated_bits"] = FRESH_DEFAULT_ACTIVATED_MASK
    m3["history"].append(
        {
            "generation": 3,
            "trigger": "manual_env",
            "added_bits": CAP_RPC_BODY_DIGEST_STRICT_V1,
            "topology_fingerprint": topology,
            "timestamp_unix": 1_765_000_020,
        }
    )
    validate_manifest_transition(m2, m3)

    # #discussion_r4812502980: rewritten/inconsistent history across transition must fail
    rewritten = json.loads(json.dumps(m2))
    rewritten["history"][0]["timestamp_unix"] = 1
    _assert_raises(ManifestValidationError, validate_manifest_transition, m1, rewritten)

    wrong_added = json.loads(json.dumps(m3))
    wrong_added["history"][-1]["added_bits"] = 0
    _assert_raises(ManifestValidationError, validate_manifest_transition, m2, wrong_added)

    return {
        "wire_header": wire,
        "negative_cases_checked": len(negative_header_sets) + 4,
        "a4_reversible_generations": [1, 2, 3],
    }


def _verify_any_response_capability_headers(resp_headers: Sequence[tuple[str, str]]) -> str | None:
    """If an HTTP response includes capability bitset headers, ensure they match v1 wire syntax."""
    values = [v for k, v in resp_headers if k.lower() == RPC_CAPABILITY_BITSET_HEADER]
    if not values:
        return None
    if len(values) > 1:
        raise CaseFailed(f"server emitted duplicate {RPC_CAPABILITY_BITSET_HEADER} headers: {values!r}")
    try:
        parse_capability_bitset_header(values[0])
    except CapabilityProtocolError as exc:
        raise CaseFailed(f"server emitted malformed {RPC_CAPABILITY_BITSET_HEADER}: {exc}") from exc
    return values[0]


def _raw_http_request(
    client: SigV4Client,
    method: str,
    path: str,
    headers: Sequence[tuple[str, str]] = (),
    body: bytes = b"",
    conn: http.client.HTTPConnection | None = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """Send an HTTP request preserving duplicate header names without dropping errors silently."""
    own_conn = conn is None
    active_conn = conn if conn is not None else client._connection()
    try:
        active_conn.putrequest(method.upper(), path)
        active_conn.putheader("Host", client.host_header)
        for hk, hv in headers:
            active_conn.putheader(hk, hv)
        if body:
            active_conn.putheader("Content-Length", str(len(body)))
        active_conn.endheaders(body if body else None)
        resp = active_conn.getresponse()
        data = resp.read()
        return resp.status, resp.getheaders(), data
    except (OSError, http.client.HTTPException) as exc:
        raise EndpointUnavailable(f"{method} {path} with headers={list(headers)!r} failed: {exc}") from exc
    finally:
        if own_conn:
            active_conn.close()


def case_fcap_102(client: SigV4Client) -> dict[str, Any]:
    """FCAP-102: Live S3, Admin, and health non-interference under unsolicited/malformed capability headers."""
    # 1. Baseline health checks (no capability headers = 1.0.x style)
    ready = client.request("GET", "/minio/health/ready", sign=False)
    require_status(ready, 200, "GET /minio/health/ready baseline")
    _verify_any_response_capability_headers(ready.raw_headers)

    cluster_health = client.request("GET", "/minio/health/cluster", sign=False)
    if cluster_health.status not in (200, 503):
        raise CaseFailed(f"GET /minio/health/cluster unexpected status {cluster_health.status}")
    _verify_any_response_capability_headers(cluster_health.raw_headers)

    # 2. Unsolicited / malformed / unknown-version / partial / duplicate headers on health must not fail or drop sockets
    unsolicited_batches: list[tuple[str, list[tuple[str, str]]]] = [
        ("valid_v1_unsolicited", [(RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:00000000000300aa"), (RPC_CAPABILITY_BITSET_PROOF_HEADER, "Zm9yZ2Vk")]),
        ("malformed_hex", [(RPC_CAPABILITY_BITSET_HEADER, "v1:BADHEX:0000000000000000"), (RPC_CAPABILITY_BITSET_PROOF_HEADER, "invalid")]),
        ("unknown_version", [(RPC_CAPABILITY_BITSET_HEADER, "v99:0000000000000055:000000000000002a")]),
        ("proof_only_partial", [(RPC_CAPABILITY_BITSET_PROOF_HEADER, "AAAA")]),
        ("duplicate_bitset", [(RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:0000000000000000"), (RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000000:0000000000000000")]),
    ]
    for label, hdrs in unsolicited_batches:
        status, resp_hdrs, _ = _raw_http_request(client, "GET", "/minio/health/ready", headers=hdrs)
        if status != 200:
            raise CaseFailed(f"health/ready rejected {label} capability headers with HTTP {status}")
        _verify_any_response_capability_headers(resp_hdrs)

    # 3. Optional Admin v3 /info non-interference check (accept 200 or 404/403 depending on mock vs live)
    admin_clean = client.request("GET", "/rustfs/admin/v3/info")
    admin_with_cap = client.request(
        "GET",
        "/rustfs/admin/v3/info",
        headers={
            RPC_CAPABILITY_BITSET_HEADER: "v99:0000000000000000:0000000000000000",
            RPC_CAPABILITY_BITSET_PROOF_HEADER: "forged-observe-only",
        },
    )
    if admin_clean.status != admin_with_cap.status:
        raise CaseFailed(
            f"Admin v3 /info behavior diverged with capability headers: clean={admin_clean.status}, with_cap={admin_with_cap.status}"
        )

    # 4. S3 bucket & object CRUD parity with and without malformed capability headers
    bucket = unique_bucket("fcap102")
    require_status(client.request("PUT", f"/{bucket}"), (200, 204), f"CreateBucket {bucket}")
    payload_clean = b"fleet-cap-observe-only-clean-1.0.x-compat"
    payload_cap = b"fleet-cap-observe-only-signed-malformed-header"

    try:
        require_status(client.request("PUT", f"/{bucket}/clean.bin", body=payload_clean), 200, "PUT clean.bin")
        put_cap = client.request(
            "PUT",
            f"/{bucket}/with-cap.bin",
            headers={
                RPC_CAPABILITY_BITSET_HEADER: "v99:nothex:0000000000000000",
                RPC_CAPABILITY_BITSET_PROOF_HEADER: "malformed-proof",
            },
            body=payload_cap,
        )
        require_status(put_cap, 200, "PUT with-cap.bin")

        get_clean = client.request("GET", f"/{bucket}/clean.bin")
        require_status(get_clean, 200, "GET clean.bin")
        if sha256_hex(get_clean.body) != sha256_hex(payload_clean):
            raise CaseFailed("clean.bin payload SHA-256 mismatch")

        get_cap = client.request(
            "GET",
            f"/{bucket}/with-cap.bin",
            headers={RPC_CAPABILITY_BITSET_HEADER: "v1:0000000000000055:00000000000300aa"},
        )
        require_status(get_cap, 200, "GET with-cap.bin")
        if sha256_hex(get_cap.body) != sha256_hex(payload_cap):
            raise CaseFailed("with-cap.bin payload SHA-256 mismatch")
    finally:
        client.request("DELETE", f"/{bucket}/clean.bin")
        client.request("DELETE", f"/{bucket}/with-cap.bin")
        client.request("DELETE", f"/{bucket}")

    return {
        "bucket": bucket,
        "health_batches_passed": len(unsolicited_batches),
        "admin_status_parity": admin_clean.status,
    }


def case_fcap_103(client: SigV4Client) -> dict[str, Any]:
    """FCAP-103: Persistent HTTP keep-alive connection stays healthy across mixed capability header sequences."""
    sequence: list[tuple[str, list[tuple[str, str]]]] = [
        ("baseline_no_headers", []),
        ("valid_v1_format_unauth_proof", [(RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:000000000000002a"), (RPC_CAPABILITY_BITSET_PROOF_HEADER, "invalid")]),
        ("malformed_uppercase", [(RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000055:000000000000000A")]),
        ("duplicate_headers", [(RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000001:0000000000000000"), (RPC_CAPABILITY_BITSET_HEADER, "v1:0000000000000002:0000000000000000")]),
        ("post_fault_baseline_no_headers", []),
    ]
    conn = client._connection()
    statuses: list[int] = []
    try:
        for idx, (label, hdrs) in enumerate(sequence):
            req_hdrs = list(hdrs) + [("Connection", "keep-alive")]
            status, resp_hdrs, _ = _raw_http_request(client, "GET", "/minio/health/ready", headers=req_hdrs, conn=conn)
            if status != 200:
                raise CaseFailed(f"keep-alive step {idx} ({label}) returned HTTP {status}")
            _verify_any_response_capability_headers(resp_hdrs)
            statuses.append(status)
    finally:
        conn.close()
    return {"keepalive_steps": len(statuses), "statuses": statuses}


CASES = {
    "FCAP-101": ("ObserveOnlyHandshakeWireAndLedgerContract", case_fcap_101),
    "FCAP-102": ("LiveClusterCapabilityHeaderNonInterference", case_fcap_102),
    "FCAP-103": ("LivePersistentConnectionCapabilityResilience", case_fcap_103),
}


def main(argv: Sequence[str] | None = None) -> int:
    return run_case_suite("fleet-capability-observe-probe", CASES, argv)


if __name__ == "__main__":
    raise SystemExit(main())
