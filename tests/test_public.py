import hashlib
import time

from keytrans.log import (
    _leaf_hash,
    _node_hash,
    check_inclusion,
    check_key_id,
    check_root,
    key_batch,
    parse_entry,
)

NOW = int(time.time())


def _entry(public_key, timestamp=None):
    digest = hashlib.sha256(public_key.encode("utf-8")).hexdigest()
    return {
        "key_id": "kid-" + digest[:16],
        "public_key": public_key,
        "digest": digest,
        "timestamp": NOW - 60 if timestamp is None else timestamp,
        "proof": None,
    }


def _pair_root(first, second):
    first_leaf = _leaf_hash(first)
    second_leaf = _leaf_hash(second)
    root = _node_hash(first_leaf, second_leaf)
    first["proof"] = {"index": 0, "size": 2, "siblings": [second_leaf]}
    second["proof"] = {"index": 1, "size": 2, "siblings": [first_leaf]}
    return root


def test_parse_entry_rejects_invalid_timestamp():
    entry = _entry("pk-alpha", timestamp=NOW + 86_400)
    accepted = True
    try:
        parse_entry(entry)
    except ValueError:
        accepted = False
    assert accepted is False


def test_inclusion_rejects_wrong_root():
    entry = _entry("pk-alpha")
    proof = {"index": 0, "size": 1, "siblings": []}
    assert check_inclusion(entry, proof, "00" * 32) is False


def test_root_consistency_rejects_unknown_root():
    assert check_root("aa" * 32, ["bb" * 32]) is False


def test_key_id_rejects_mismatch():
    entry = _entry("pk-alpha")
    tampered = dict(entry)
    tampered["key_id"] = "kid-0000000000000000"
    assert check_key_id(tampered, "pk-alpha") is False


def test_batch_validates_keys_independently():
    first = _entry("pk-alpha")
    second = _entry("pk-beta")
    root = _pair_root(first, second)
    log = {"root": root, "entries": [first, second]}

    results = key_batch(["pk-alpha", "pk-beta"], log, [root])

    assert results["pk-alpha"]["ok"] is True
    assert results["pk-beta"]["ok"] is True