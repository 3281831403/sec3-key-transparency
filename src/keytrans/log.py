"""Validation helpers for a transparent signing-key log.

The data model used by this module is deliberately small and plain:

``entry``
    A mapping with ``key_id``, ``public_key``, ``digest``, ``timestamp`` and
    ``proof`` members.  ``digest`` is the lower-case SHA-256 hex digest of the
    UTF-8 encoded public key.  ``key_id`` is ``kid-`` followed by the first
    sixteen hex characters of that digest.

``proof``
    A mapping with ``index``, ``size`` and ``siblings``.  ``siblings`` is a
    list of lower-case SHA-256 hex digests ordered from the leaf upwards.

``log``
    A mapping with ``root``, ``entries`` and, optionally, ``old_root`` and
    ``consistency_proof``.

The Merkle tree hashes a leaf as SHA-256 over a zero byte followed by a
canonical JSON representation of the entry identity fields, and hashes an
inner node as SHA-256 over a one byte followed by the two child digests.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

MIN_TIMESTAMP = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_FUTURE_SKEW = 300
_HEX = frozenset("0123456789abcdef")


def _is_hex_digest(value: Any) -> bool:
    """Return whether value is a lower-case SHA-256 hex digest."""

    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in _HEX for character in value)
    )


def _fingerprint(public_key: str) -> str:
    """Return the full SHA-256 fingerprint of a public key."""

    return hashlib.sha256(public_key.encode("utf-8")).hexdigest()


def _key_id(public_key: str) -> str:
    """Return the canonical key identifier for a public key."""

    return "kid-" + _fingerprint(public_key)[:16]


def _timestamp_ok(value: Any) -> bool:
    """Return whether value is a plausible Unix timestamp in seconds."""

    if isinstance(value, bool) or not isinstance(value, int):
        return False
    now = int(time.time())
    return MIN_TIMESTAMP <= value <= now + MAX_FUTURE_SKEW


def _entry_identity(entry: dict) -> dict:
    """Return the canonical identity fields covered by a log leaf."""

    return {
        "key_id": entry.get("key_id"),
        "public_key": entry.get("public_key"),
        "digest": entry.get("digest"),
        "timestamp": entry.get("timestamp"),
    }


def _leaf_hash(entry: dict) -> str:
    """Return the Merkle leaf digest for an entry."""

    payload = json.dumps(
        _entry_identity(entry), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def _node_hash(left: str, right: str) -> str:
    """Return the Merkle inner-node digest for two child digests."""

    return hashlib.sha256(
        b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)
    ).hexdigest()


def _consistency_step(previous: str, link: str) -> str:
    """Return the next root in a consistency hash chain."""

    return hashlib.sha256(
        b"\x02kt-consistency\x00"
        + bytes.fromhex(previous)
        + bytes.fromhex(link)
    ).hexdigest()


def parse_entry(entry: dict) -> dict:
    """Parse and validate the shape of a key log entry.

    Returns a normalized mapping containing the key identifier, public key,
    digest, timestamp and inclusion proof.  Malformed input raises ValueError.
    """

    if not isinstance(entry, dict):
        raise ValueError("entry must be a mapping")

    key_id = entry.get("key_id")
    digest = entry.get("digest")
    public_key = entry.get("public_key")

    if not isinstance(key_id, str) or not key_id:
        raise ValueError("entry is missing key_id")
    if not _is_hex_digest(digest):
        raise ValueError("entry has an invalid digest")
    if not isinstance(public_key, str) or not public_key:
        raise ValueError("entry is missing public_key")
    if not _timestamp_ok(entry.get("timestamp")):
        raise ValueError("entry has an invalid timestamp")

    return {
        "key_id": key_id,
        "digest": digest,
        "timestamp": entry.get("timestamp"),
        "public_key": public_key,
        "proof": entry.get("proof"),
    }


def check_inclusion(entry: dict, proof: dict, root: str) -> bool:
    """Check an inclusion proof for an entry against a log root."""

    if not isinstance(entry, dict) or not isinstance(proof, dict):
        return False
    if not _is_hex_digest(root):
        return False
    if not all(
        key in entry
        for key in ("key_id", "public_key", "digest", "timestamp")
    ):
        return False

    index = proof.get("index")
    size = proof.get("size")
    siblings = proof.get("siblings")

    if isinstance(index, bool) or not isinstance(index, int):
        return False
    if isinstance(size, bool) or not isinstance(size, int):
        return False
    if size < 1 or index < 0 or index >= size:
        return False
    if not isinstance(siblings, list) or len(siblings) > 64:
        return False

    node = _leaf_hash(entry)
    for sibling in siblings:
        if not _is_hex_digest(sibling):
            return False
        if index & 1:
            node = _node_hash(sibling, node)
        else:
            node = _node_hash(node, sibling)
        index >>= 1

    return node == root


def check_root(root: str, known_roots: list[str]) -> bool:
    """Check whether a log root is one of the roots known to the client."""

    if not isinstance(root, str) or not root:
        return False
    if not known_roots:
        return False
    try:
        return root in set(known_roots)
    except TypeError:
        return False


def check_key_id(entry: dict, public_key: str) -> bool:
    """Check that an entry carries the identifier and digest of a public key."""

    if not isinstance(entry, dict):
        return False
    if not isinstance(public_key, str) or not public_key:
        return False

    expected = _fingerprint(public_key)
    claimed = entry.get("digest")
    if not isinstance(claimed, str):
        return False
    if entry.get("key_id") != _key_id(public_key):
        return False
    return claimed == expected


def check_consistency(
    old_root: str, new_root: str, proof: dict
) -> bool:
    """Check that a consistency proof links an old root to a new root."""

    if not _is_hex_digest(old_root) or not _is_hex_digest(new_root):
        return False
    if not isinstance(proof, dict):
        return False
    if proof.get("old_root") != old_root or proof.get("new_root") != new_root:
        return False

    path = proof.get("path")
    if old_root == new_root:
        return path == []
    if not isinstance(path, list) or not path:
        return False

    node = old_root
    for link in path:
        if not _is_hex_digest(link):
            return False
        node = _consistency_step(node, link)
    return node == new_root


def _find_entry(public_key: str, log: dict) -> dict | None:
    """Find the log entry registered for a public key."""

    wanted = _key_id(public_key)
    entries = log.get("entries")
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if isinstance(entry, dict) and entry.get("key_id") == wanted:
            return entry
    return None


def _verify_registered(
    public_key: str, entry: dict, log: dict, known_roots: list[str]
) -> dict:
    """Run the individual checks for a candidate registered entry."""

    reasons: list[str] = []
    root = log.get("root")

    if not check_root(root, known_roots):
        reasons.append("untrusted_root")
    if not check_key_id(entry, public_key):
        reasons.append("key_id_mismatch")
    reasons.extend(validate_entry(entry))
    if not check_inclusion(entry, entry.get("proof"), root):
        reasons.append("inclusion_proof_invalid")

    old_root = log.get("old_root")
    if old_root is not None:
        if not check_consistency(
            old_root, root, log.get("consistency_proof")
        ):
            reasons.append("consistency_proof_invalid")

    return {
        "ok": not reasons,
        "key_id": _key_id(public_key),
        "entry": entry,
        "reasons": reasons,
    }


def verify_key(public_key: str, log: dict, known_roots: list[str]) -> dict:
    """Validate a public key against a transparent log and known roots."""

    if not isinstance(public_key, str) or not public_key:
        return {
            "ok": False,
            "key_id": None,
            "entry": None,
            "reasons": ["invalid_public_key"],
        }
    if not isinstance(log, dict):
        return {
            "ok": False,
            "key_id": _key_id(public_key),
            "entry": None,
            "reasons": ["invalid_log"],
        }

    root = log.get("root")
    entry = _find_entry(public_key, log)
    if entry is None:
        reasons: list[str] = ["unregistered_key"]
        if not check_root(root, known_roots):
            reasons.append("untrusted_root")
        return {
            "ok": not reasons,
            "key_id": _key_id(public_key),
            "entry": None,
            "reasons": reasons,
        }

    return _verify_registered(public_key, entry, log, known_roots)


def validate_entry(entry: dict) -> list[str]:
    """Return the problems found in an entry, empty when it is complete."""

    if not isinstance(entry, dict):
        return ["entry_must_be_mapping"]

    problems: list[str] = []
    if not entry.get("key_id"):
        problems.append("missing_key_id")
    if not _timestamp_ok(entry.get("timestamp")):
        problems.append("invalid_timestamp")
    proof = entry.get("proof")
    if not isinstance(proof, dict) or not proof:
        problems.append("missing_proof")
    return problems


def key_batch(
    keys: list[str], log: dict, known_roots: list[str]
) -> dict:
    """Validate several public keys and return one result per key."""

    results: dict[str, dict] = {}
    if not isinstance(keys, (list, tuple)):
        return results

    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or not entries:
        for public_key in keys:
            results[public_key] = {
                "ok": False,
                "key_id": None,
                "entry": None,
                "reasons": ["no_entries"],
            }
        return results

    for public_key in keys:
        results[public_key] = verify_key(
            public_key, log, known_roots
        )
    return results