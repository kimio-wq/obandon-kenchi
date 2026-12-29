#!/usr/bin/env python3

import base64
import hashlib
import hmac
import json
import os
import struct
import sys

ALG = "chacha20-hmac-sha256"
PAD_BLOCK = 1024
NONCE_LEN = 12

class CryptoError(Exception):
    pass

def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)

def chacha20_block(key, nonce, counter):

    if len(key) != 32 or len(nonce) != NONCE_LEN:
        raise CryptoError("bad key/nonce length")
    consts = struct.unpack("<4I", b"expand 32-byte k")
    state = list(consts) + list(struct.unpack("<8I", key)) \
        + [counter & 0xFFFFFFFF] + list(struct.unpack("<3I", nonce))
    work = list(state)
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    out = [(work[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)

def chacha20_xor(key, nonce, data, counter=0):
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        stream = chacha20_block(key, nonce, counter)
        counter += 1
        chunk = data[off:off + 64]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ stream[i]
    return bytes(out)

def derive_keys(secret):
    if not secret:
        raise CryptoError("empty secret")
    enc_key = hashlib.sha256(
        ("my-chart-alert-enc-v1:" + secret).encode("utf-8")).digest()
    mac_key = hashlib.sha256(
        ("my-chart-alert-mac-v1:" + secret).encode("utf-8")).digest()
    return enc_key, mac_key

def pad_plaintext(raw):

    target = max(PAD_BLOCK,
                 ((len(raw) + PAD_BLOCK - 1) // PAD_BLOCK) * PAD_BLOCK)
    return raw + b" " * (target - len(raw))

def _mac(mac_key, nonce_b64, ct_b64):
    msg = ("my-chart-alert-v1." + nonce_b64 + "." + ct_b64).encode("ascii")
    return hmac.new(mac_key, msg, hashlib.sha256).digest()

def encrypt_json(obj, secret, nonce=None):

    enc_key, mac_key = derive_keys(secret)
    raw = json.dumps(obj, ensure_ascii=False,
                     separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(NONCE_LEN) if nonce is None else nonce
    if len(nonce) != NONCE_LEN:
        raise CryptoError("bad nonce length")
    ct = chacha20_xor(enc_key, nonce, pad_plaintext(raw))
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    ct_b64 = base64.b64encode(ct).decode("ascii")
    mac_b64 = base64.b64encode(_mac(mac_key, nonce_b64, ct_b64)).decode("ascii")
    return {"v": 1, "alg": ALG, "nonce": nonce_b64, "ct": ct_b64,
            "mac": mac_b64}

def decrypt_json(envelope, secret):

    if not isinstance(envelope, dict):
        raise CryptoError("envelope is not an object")
    if envelope.get("v") != 1 or envelope.get("alg") != ALG:
        raise CryptoError("unsupported envelope version/alg")
    nonce_b64, ct_b64, mac_b64 = (envelope.get("nonce"),
                                  envelope.get("ct"), envelope.get("mac"))
    if not all(isinstance(s, str) for s in (nonce_b64, ct_b64, mac_b64)):
        raise CryptoError("envelope fields missing")
    enc_key, mac_key = derive_keys(secret)
    expected = _mac(mac_key, nonce_b64, ct_b64)
    try:
        given = base64.b64decode(mac_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
        ct = base64.b64decode(ct_b64, validate=True)
    except Exception:
        raise CryptoError("envelope is not valid base64") from None
    if not hmac.compare_digest(expected, given):
        raise CryptoError("mac mismatch (tampered or wrong key)")
    if len(nonce) != NONCE_LEN or not ct or len(ct) % PAD_BLOCK != 0:
        raise CryptoError("bad nonce/ciphertext length")

    if base64.b64encode(nonce).decode("ascii") != nonce_b64 \
            or base64.b64encode(ct).decode("ascii") != ct_b64:
        raise CryptoError("non-canonical base64")
    raw = chacha20_xor(enc_key, nonce, ct)
    try:
        obj = json.loads(raw.decode("utf-8").rstrip(" "))
    except Exception:
        raise CryptoError("plaintext is not valid JSON") from None
    if not isinstance(obj, dict):
        raise CryptoError("plaintext is not an object")
    return obj

def encrypt_file(src_path, dst_path, secret):
    with open(src_path, encoding="utf-8") as f:
        obj = json.load(f)
    envelope = encrypt_json(obj, secret)
    tmp = dst_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(envelope, f, ensure_ascii=False, indent=1)
        f.write("\n")
    os.replace(tmp, dst_path)

def decrypt_file(src_path, dst_path, secret):
    with open(src_path, encoding="utf-8") as f:
        envelope = json.load(f)
    obj = decrypt_json(envelope, secret)
    tmp = dst_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
        f.write("\n")
    os.replace(tmp, dst_path)

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 3 or argv[0] not in ("encrypt", "decrypt"):
        print("usage: crypto.py encrypt|decrypt <in> <out> "
              "(key from ALERT_ENC_KEY)", file=sys.stderr)
        return 2
    secret = os.environ.get("ALERT_ENC_KEY", "")
    if not secret:
        print("error: ALERT_ENC_KEY is not set", file=sys.stderr)
        return 2
    try:
        if argv[0] == "encrypt":
            encrypt_file(argv[1], argv[2], secret)
        else:
            decrypt_file(argv[1], argv[2], secret)
    except CryptoError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print("done")
    return 0

if __name__ == "__main__":
    sys.exit(main())
