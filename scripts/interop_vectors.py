#!/usr/bin/env python3
"""Independent reference-Argon2/libsodium fixtures. TEST VALUES ONLY, never client code."""
import argparse
import base64
import hashlib
import hmac
import json
import struct
import unicodedata
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from kyber_py.ml_kem import ML_KEM_1024
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_encrypt as encrypt,
    crypto_aead_xchacha20poly1305_ietf_decrypt as decrypt,
)
from nacl.exceptions import CryptoError, TypeError as InvalidParameters

ROOT = Path(__file__).resolve().parents[1]


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def compact(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def canonical_decode(value):
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64(raw) != value:
        raise ValueError("noncanonical base64url")
    return raw


def unframe(frame, max_json, max_frame):
    if not 65536 <= len(frame) <= max_frame or len(frame) % 65536:
        raise ValueError("invalid frame size")
    length = int.from_bytes(frame[:4], "big")
    if length > max_json or length > len(frame) - 4:
        raise ValueError("invalid length prefix")
    return frame[4:4 + length]


def pq_aad(bundle, domain, origin):
    usage = bundle.get("usage")
    return compact(["openless-cloud-sync", bundle["protocolVersion"], domain, origin,
                    bundle["ownerGithubId"], bundle["vaultId"], bundle["keyId"],
                    bundle["baseRevision"], bundle["revision"], bundle["operationId"],
                    bundle["kind"], bundle["payloadSchemaVersion"], bundle["cryptoProfile"],
                    bundle["aead"], bundle["codec"], bundle["kemCiphertext"],
                    bundle["snapshot"]["nonce"], usage["nonce"] if usage is not None else None])


def pq_key(root, shared, aad):
    prk = hmac.digest(root, shared, "sha512")
    return hmac.digest(prk, aad + b"\x01", "sha512")[:32]


def pq_vector(legacy_vector):
    legacy = legacy_vector["snapshot"]
    origin = "https://sync.openless.example"
    root, seed, coins = bytes(range(32)), bytes(range(32, 96)), bytes(range(96, 128))
    public, private = ML_KEM_1024.key_derive(seed)
    shared, kem = ML_KEM_1024._encaps_internal(public, coins)  # Fixed test randomness only.
    assert ML_KEM_1024.decaps(private, kem) == shared
    bundle = {name: legacy[name] for name in ["ownerGithubId", "vaultId", "keyId", "baseRevision",
                                              "revision", "operationId", "aead", "codec"]}
    bundle.update(protocolVersion=2, payloadSchemaVersion=1, kind="snapshot",
                  cryptoProfile="ml-kem-1024-hkdf-sha512-xchacha20poly1305-v2", kemCiphertext=b64(kem),
                  snapshot={"nonce": b64(bytes(range(128, 152)))}, usage={"nonce": b64(bytes(range(152, 176)))})
    fixture = {"formatVersion": 1, "testOnly": True, "recoveryRootHex": root.hex(), "kemSeedHex": seed.hex(),
               "kemRandomnessHex": coins.hex(), "encapsulationKeyHex": public.hex(), "sharedSecretHex": shared.hex(),
               "origin": origin, "bundle": bundle, "domains": {}}
    for field, domain, document, max_json, max_frame in [
        ("snapshot", "snapshot", legacy_vector["recoveredJson"], 15728640, 16777216),
        ("usage", "service-usage", {"version": 1, "records": []}, 1048572, 1048576),
    ]:
        payload = bundle[field]
        aad = pq_aad(bundle, domain, origin)
        key = pq_key(root, shared, aad)
        nonce = canonical_decode(payload["nonce"])
        plaintext = compact(document)
        frame = struct.pack(">I", len(plaintext)) + plaintext
        frame += bytes(i % 251 for i in range(65536 - len(frame)))
        ciphertext = encrypt(frame, aad, nonce, key)
        payload.update(ciphertext=b64(ciphertext), ciphertextSha256=hashlib.sha256(ciphertext).hexdigest())
        assert unframe(decrypt(ciphertext, aad, nonce, key), max_json, max_frame) == plaintext
        fixture["domains"][field] = {"aadHex": aad.hex(), "keyHex": key.hex(), "jsonHex": plaintext.hex()}
        assert_invalid(ciphertext, aad, nonce, key, frame, max_json, max_frame, payload["ciphertext"])
        for changed in [dict(bundle, ownerGithubId="54321"),
                        dict(bundle, vaultId="ad8940b8-854c-4e37-9d74-77d01c5877e2"),
                        dict(bundle, protocolVersion=1), dict(bundle, keyId=bundle["vaultId"])]:
            reject(CryptoError, decrypt, ciphertext, pq_aad(changed, domain, origin), nonce, key)
        reject(CryptoError, decrypt, ciphertext, pq_aad(bundle, domain, "https://other.example"), nonce, key)
        reject(CryptoError, decrypt, ciphertext, pq_aad(bundle, "service-usage" if field == "snapshot" else "snapshot", origin), nonce, key)
        reject(CryptoError, decrypt, ciphertext, pq_aad(dict(bundle, usage=None), domain, origin), nonce, key)
        changed_kem = bytes([kem[0] ^ 1]) + kem[1:]
        changed_aad = pq_aad(dict(bundle, kemCiphertext=b64(changed_kem)), domain, origin)
        reject(CryptoError, decrypt, ciphertext, changed_aad, nonce,
               pq_key(root, ML_KEM_1024.decaps(private, changed_kem), changed_aad))
        reject(CryptoError, decrypt, ciphertext, aad, nonce, pq_key(bytes(32), shared, aad))
    return fixture


def reject(error, function, *args):
    try:
        function(*args)
    except error:
        return
    raise AssertionError(f"{function.__name__} unexpectedly accepted invalid input")


def assert_invalid(ciphertext, aad, nonce, key, frame, max_json, max_frame, encoded):
    reordered = json.loads(aad)
    reordered[3], reordered[4] = reordered[4], reordered[3]
    reject(CryptoError, decrypt, ciphertext, compact(reordered), nonce, key)
    original = json.loads(aad)
    owner = 4 if original[1] == 2 else 3
    for index, replacement in [(owner, "54321"), (owner + 1, "ad8940b8-854c-4e37-9d74-77d01c5877e2")]:
        changed = list(original)
        changed[index] = replacement
        reject(CryptoError, decrypt, ciphertext, compact(changed), nonce, key)
    reject(InvalidParameters, decrypt, ciphertext, aad, nonce[:-1], key)
    reject(CryptoError, decrypt, ciphertext[:-1], aad, nonce, key)
    reject(CryptoError, decrypt, bytes([ciphertext[0] ^ 1]) + ciphertext[1:], aad, nonce, key)
    reject(ValueError, unframe, b"\xff" * 4 + frame[4:], max_json, max_frame)
    reject(ValueError, unframe, bytes(max_frame + 65536), max_json, max_frame)
    reject(ValueError, canonical_decode, encoded + "=")
    reject(ValueError, canonical_decode, encoded[:-1] + "B")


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
    assert_invalid(ciphertext, aad, nonce, key, framed, 15728640, 16777216, snapshot["ciphertext"])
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
    assert_invalid(ciphertext, aad, nonce, key, frame, 1048572, 1048576, snapshot["ciphertext"])
    return {"formatVersion": 1, "testOnly": True, "passwordInput": password, "salt": b64(salt),
            "derivedKeyHex": key.hex(), "aadUtf8Hex": aad.hex(), "plaintextJsonUtf8Hex": plaintext.hex(),
            "recoveredJson": document, "padding": {"pattern": "index-mod-251", "length": padding_length},
            "snapshot": snapshot}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Regenerate the V2 public TEST fixture; always check historical V1 fixtures")
    args = parser.parse_args()
    expected = {"formatVersion": 1, "vectors": [vector("云同步Cafe\u0301-Vector2026!", 0), vector("测试A9-Interoperability!", 1)]}
    for name, value in [("v1.json", expected), ("service-usage-v1.json", usage_vector()),
                        ("v2.json", pq_vector(expected["vectors"][0]))]:
        path = ROOT / "tests/vectors" / name
        if args.write and name == "v2.json":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        else:
            assert json.loads(path.read_text(encoding="utf-8")) == value, f"Independent implementation disagrees with {name}"
    print("PASS: independent Argon2, FIPS 203 ML-KEM-1024, HKDF and libsodium; 2 V1, 1 Usage V1, 2 V2 domains with negative cases")


if __name__ == "__main__":
    main()
