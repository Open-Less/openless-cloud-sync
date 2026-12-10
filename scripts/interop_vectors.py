#!/usr/bin/env python3
"""Independent reference-Argon2/libsodium fixtures. TEST VALUES ONLY, never client code."""
import argparse
import base64
import hashlib
import json
import struct
import unicodedata
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt,
)
from nacl.exceptions import CryptoError
import interop_v2

ROOT = Path(__file__).resolve().parents[1]


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def compact(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def vector(password: str, index: int) -> dict:
    normalized = unicodedata.normalize("NFC", password)
    salt = bytes(range(index, index + 16))
    nonce = bytes(range(index, index + 24))
    key = hash_secret_raw(normalized.encode(), salt, 3, 65536, 4, 32, Type.ID, 19)
    snapshot = {
        "protocolVersion": 1, "payloadSchemaVersion": 1, "ownerGithubId": "12345",
        "vaultId": "be406ca5-37fa-4b26-9a9a-74c1aad48eae",
        "keyId": "7250d1bd-5a3e-42b0-91dc-df0cb0608221",
        "baseRevision": "9007199254740992", "revision": "9007199254740993",
        "operationId": "e1d8c32e-d209-4e56-8735-bc66b8684c71", "kind": "snapshot",
        "cryptoProfile": "argon2id-xchacha20poly1305-v1",
        "kdf": {"name": "argon2id", "version": 19, "memoryKiB": 65536,
                "iterations": 3, "parallelism": 4, "salt": b64(salt)},
        "aead": "xchacha20poly1305-ietf", "codec": "json-pad64k-v1", "nonce": b64(nonce),
    }
    aad = compact([
        "openless-cloud-sync", 1, "snapshot", snapshot["ownerGithubId"], snapshot["vaultId"],
        snapshot["keyId"], snapshot["baseRevision"], snapshot["revision"], snapshot["operationId"],
        snapshot["kind"], 1, snapshot["cryptoProfile"], "argon2id", 19, 65536, 3, 4, b64(salt),
        snapshot["aead"], snapshot["codec"],
    ])
    document = {
        "schemaVersion": 1, "exportedAt": "2026-09-23T00:00:00Z",
        "sourceDevice": {"id": "fixture-device", "os": "test", "arch": "test", "appVersion": "0.1.0"},
        "documents": [{"id": "main", "kind": "preferences", "schemaVersion": 1,
                       "value": {"language": "zh-CN", "testText": "云同步 café"}}], "tombstones": [],
    }
    plaintext_json = compact(document)
    padding_length = 65536 - 4 - len(plaintext_json)
    padding = bytes(i % 251 for i in range(padding_length))
    framed = struct.pack(">I", len(plaintext_json)) + plaintext_json + padding
    ciphertext = encrypt(framed, aad, nonce, key)
    assert decrypt(ciphertext, aad, nonce, key) == framed
    snapshot["ciphertext"] = b64(ciphertext)
    snapshot["ciphertextSha256"] = hashlib.sha256(ciphertext).hexdigest()
    return {
        "name": f"unicode-{index}", "testOnly": True, "passwordInput": password,
        "passwordNfc": normalized, "passwordUtf8Hex": normalized.encode().hex(), "derivedKeyHex": key.hex(),
        "aadUtf8Hex": aad.hex(), "plaintextJsonUtf8Hex": plaintext_json.hex(), "recoveredJson": document,
        "padding": {"pattern": "index-mod-251", "length": padding_length, "sha256": hashlib.sha256(padding).hexdigest()},
        "snapshot": snapshot,
    }


def usage_vector() -> dict:
    password = "云同步Cafe\u0301-Vector2026!"
    normalized = unicodedata.normalize("NFC", password)
    salt = bytes(range(16))
    nonce = bytes(range(32, 56))
    key = hash_secret_raw(normalized.encode(), salt, 3, 65536, 4, 32, Type.ID, 19)
    snapshot = {
        "protocolVersion": 1, "payloadSchemaVersion": 1, "ownerGithubId": "12345",
        "vaultId": "be406ca5-37fa-4b26-9a9a-74c1aad48eae",
        "keyId": "7250d1bd-5a3e-42b0-91dc-df0cb0608221",
        "baseRevision": "9007199254740992", "revision": "9007199254740993",
        "operationId": "6141fa7e-d06f-47b4-9b16-ec92f4083685",
        "aead": "xchacha20poly1305-ietf", "codec": "json-pad64k-v1", "nonce": b64(nonce),
    }
    aad = compact([
        "openless-cloud-sync", 1, "service-usage", snapshot["ownerGithubId"], snapshot["vaultId"],
        snapshot["keyId"], snapshot["baseRevision"], snapshot["revision"], snapshot["operationId"],
        1, snapshot["aead"], snapshot["codec"],
    ])
    document = {"version": 1, "records": [{
        "id": "d7823e4d-19fa-4780-b605-f9abf2d3d5e3", "occurredAtMs": 1795104000000,
        "kind": "llm", "purpose": "translation", "outcome": "succeeded",
        "provider": "fixture-provider", "inputAccounting": "inclusive", "inputTokens": 10,
    }]}
    plaintext = compact(document)
    padding_length = 65536 - 4 - len(plaintext)
    frame = struct.pack(">I", len(plaintext)) + plaintext + bytes(i % 251 for i in range(padding_length))
    ciphertext = encrypt(frame, aad, nonce, key)
    assert decrypt(ciphertext, aad, nonce, key) == frame
    snapshot["ciphertext"] = b64(ciphertext)
    snapshot["ciphertextSha256"] = hashlib.sha256(ciphertext).hexdigest()
    return {"formatVersion": 1, "testOnly": True, "passwordInput": password, "salt": b64(salt),
            "derivedKeyHex": key.hex(), "aadUtf8Hex": aad.hex(), "plaintextJsonUtf8Hex": plaintext.hex(),
            "recoveredJson": document, "padding": {"pattern": "index-mod-251", "length": padding_length},
            "snapshot": snapshot}


def strict_b64(value, maximum):
    if len(value) > (maximum * 4 + 2) // 3:
        raise ValueError("base64 exceeds limit")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) > maximum or b64(raw) != value:
        raise ValueError("noncanonical base64url")
    return raw


def verify_negative_v1(vector, usage):
    snapshot = vector["snapshot"]
    maximum = 1_048_592 if usage else 16_777_232
    key = bytes.fromhex(vector["derivedKeyHex"])
    aad = json.loads(bytes.fromhex(vector["aadUtf8Hex"]))
    nonce = strict_b64(snapshot["nonce"], 24)
    body = strict_b64(snapshot["ciphertext"], maximum)

    def reject(operation):
        try:
            operation()
        except (ValueError, CryptoError):
            return
        raise AssertionError("malformed legacy fixture accepted")

    def open_frame(ciphertext, header):
        if len(ciphertext) > maximum or len(ciphertext) < 65552 or (len(ciphertext) - 16) % 65536:
            raise ValueError("invalid ciphertext size")
        frame = decrypt(ciphertext, compact(header), nonce, key)
        size = struct.unpack_from(">I", frame)[0]
        if size > min(len(frame) - 4, 15_728_640):
            raise ValueError("invalid plaintext size")
        return json.loads(frame[4:4 + size])

    assert open_frame(body, aad) == vector["recoveredJson"]
    for index, value in [(2, "other-domain"), (3, "54321"),
                         (4, "ad8940b8-854c-4e37-9d74-77d01c5877e2"), (7, "9007199254740994")]:
        changed = aad.copy()
        changed[index] = value
        reject(lambda: open_frame(body, changed))
    reordered = aad.copy()
    reordered[3], reordered[4] = reordered[4], reordered[3]
    reject(lambda: open_frame(body, reordered))
    reject(lambda: open_frame(body[:-1], aad))
    reject(lambda: open_frame(bytes(maximum + 1), aad))
    reject(lambda: strict_b64(snapshot["ciphertext"] + "=", maximum))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    encoded = snapshot["ciphertext"]
    reject(lambda: strict_b64(encoded[:-1] + alphabet[alphabet.index(encoded[-1]) + 1], maximum))
    reject(lambda: open_frame(encrypt(b"\xff" * 65536, compact(aad), nonce, key), aad))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate fixed public TEST fixtures")
    args = parser.parse_args()
    expected = {"formatVersion": 1, "vectors": [vector("云同步Cafe\u0301-Vector2026!", 0), vector("测试A9-Interoperability!", 1)]}
    usage = usage_vector()
    for vector_v1 in expected["vectors"]:
        verify_negative_v1(vector_v1, False)
    verify_negative_v1(usage, True)
    for name, value in [("v1.json", expected), ("service-usage-v1.json", usage)]:
        path = ROOT / "tests/vectors" / name
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        else:
            assert json.loads(path.read_text(encoding="utf-8")) == value, f"Independent implementation disagrees with {name}"
    print("PASS: reference Argon2 + libsodium; 2 fixed V1 vectors and 1 fixed service Usage vector")
    vector_v2, expected_v2 = interop_v2.verify()
    assert vector_v2["expected"] == expected_v2
    print("PASS: V2 ML-KEM-1024 + HKDF + libsodium + DEFLATE shared vector and negative cases")


if __name__ == "__main__":
    main()
