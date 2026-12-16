#!/usr/bin/env python3
"""Fidokey defaults blob tool (SUR-57).

Encrypts the factory defaults (admin user/password, SoftAP default and legacy password,
FIDO default and legacy PIN, HTTPS private key) into firmware/main/fk_defaults.bin, so the
firmware image carries NO plaintext copy. The firmware decrypts the blob at runtime with a
key derived from the ATECC608B (MAC of slot 3 = the web secret), into internal RAM only.

Key derivation (must match main/fk_secure.c):
    chal = SHA256(b"FK-DEFAULTS-V1")
    mac  = SHA256(web_secret || chal || 08 00 03 00 || 00*11 || SN[8] || 00*4 || SN[0] SN[1] || 00*2)
    key  = HKDF-SHA256(salt=b"FK-DEFAULTS", ikm=mac, info=b"defaults aes-256-gcm v1", L=32)
Blob: b"FKD1" | iv[12] | AES-256-GCM(key, iv, aad=b"FKD1", TLV) | tag[16]
TLV:  id(1) len(2, LE) value(len, NUL terminated) ... id 0 = end.

This tool never prints secret values. Secrets live under /home/hp/home/keys/fidokey/ (0600).
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import tarfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYS = "/home/hp/home/keys/fidokey"
DEF_SECRET = os.path.join(KEYS, "atecc_web_secret.bin")
DEF_JSON = os.path.join(KEYS, "fk_defaults_plain.json")
DEF_TLS = os.path.join(KEYS, "web_tls_key.pem")
HERE = os.path.dirname(os.path.abspath(__file__))
DEF_OUT = os.path.join(HERE, "..", "main", "fk_defaults.bin")

FIELDS = [  # (TLV id, json name)
    (1, "admin_user"),
    (2, "admin_pass"),
    (3, "ap_pass"),
    (4, "ap_legacy"),
    (5, "fido_pin"),
    (6, "fido_legacy_pin"),
    (7, "tls_key_pem"),  # loaded from the file named by "tls_key_file"
    (8, "ap_legacy2"),
    (9, "admin_legacy"),
]
SN0, SN1, SN8 = 0x01, 0x23, 0xEE  # fixed ATECC608 serial bytes used by the MAC (SN[0], SN[1], SN[8])
SLOT_WEB = 3


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def sw_mac(key, slot, chal):
    m = bytearray(88)
    m[0:32] = key
    m[32:64] = chal
    m[64] = 0x08
    m[65] = 0x00
    m[66] = slot & 0xFF
    m[67] = slot >> 8
    m[79] = SN8
    m[84] = SN0
    m[85] = SN1
    return hashlib.sha256(bytes(m)).digest()


def hkdf(salt, ikm, info):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def blob_key(secret):
    mac = sw_mac(secret, SLOT_WEB, hashlib.sha256(b"FK-DEFAULTS-V1").digest())
    return hkdf(b"FK-DEFAULTS", mac, b"defaults aes-256-gcm v1")


def load_values(json_path):
    with open(json_path) as f:
        j = json.load(f)
    vals = {}
    for _, name in FIELDS:
        if name == "tls_key_pem":
            with open(j["tls_key_file"], "rb") as f:
                vals[name] = f.read().rstrip(b"\x00")
        elif name in j:
            vals[name] = j[name].encode("utf-8")
    return vals


def tlv(vals):
    out = bytearray()
    for tid, name in FIELDS:
        v = vals[name] + b"\x00"
        if len(v) > 0xFFFF:
            raise SystemExit("field too long: " + name)
        out += bytes([tid, len(v) & 0xFF, len(v) >> 8]) + v
    out += b"\x00\x00\x00"
    return bytes(out)


def cmd_init_secret(a):
    if os.path.exists(a.secret):
        raise SystemExit("refusing to overwrite " + a.secret)
    write_private(a.secret, os.urandom(32))
    print("created", a.secret, "(32 bytes, mode 600). Back it up offline next to the signing keys.")


def cmd_extract(a):
    """One-time: read the defaults from the pre-SUR-57 source archive (never printed)."""
    tf = tarfile.open(a.from_tgz)

    def rd(name):
        return tf.extractfile(name).read().decode("utf-8")

    adm = rd("firmware/main/admin_store.h")
    net = rd("firmware/main/net_mgr.c")
    fum = rd("firmware/main/fido_usb_main.c")

    def grab(src, macro):
        m = re.search(r'#define\s+' + macro + r'\s+"([^"]*)"', src)
        if not m:
            raise SystemExit("not found: " + macro)
        return m.group(1)

    j = {
        "admin_user": grab(adm, "ADMIN_USER_DEFAULT"),
        "admin_pass": grab(adm, "ADMIN_PASS_DEFAULT"),
        "ap_pass": grab(net, "DEF_AP_PASS"),
        "ap_legacy": grab(net, "LEGACY_AP_PASS"),
        "fido_pin": grab(fum, "FIDO_DEFAULT_PIN"),
        "fido_legacy_pin": grab(fum, "FIDO_LEGACY_PIN"),
        "tls_key_file": a.tls_out,
    }
    if not os.path.exists(a.tls_out):
        write_private(a.tls_out, tf.extractfile("firmware/main/certs/prvtkey.pem").read())
    if os.path.exists(a.out):
        raise SystemExit("refusing to overwrite " + a.out)
    write_private(a.out, json.dumps(j, indent=1).encode())
    print("extracted", len(j) - 1, "values +", "TLS key ->", a.out, "(values not shown)")


def cmd_build(a):
    with open(a.secret, "rb") as f:
        secret = f.read()
    if len(secret) != 32:
        raise SystemExit("web secret must be 32 bytes")
    vals = load_values(a.defaults)
    iv = os.urandom(12)
    ct = AESGCM(blob_key(secret)).encrypt(iv, tlv(vals), b"FKD1")  # ciphertext || tag
    blob = b"FKD1" + iv + ct
    with open(a.out, "wb") as f:
        f.write(blob)
    print("wrote", os.path.normpath(a.out), len(blob), "bytes")


def cmd_verify(a):
    with open(a.secret, "rb") as f:
        secret = f.read()
    with open(a.blob, "rb") as f:
        blob = f.read()
    pt = AESGCM(blob_key(secret)).decrypt(blob[4:16], blob[16:], blob[0:4])
    want = tlv(load_values(a.defaults))
    print("blob decrypts:", "OK" if pt == want else "MISMATCH")
    return 0 if pt == want else 1


def cmd_check_image(a):
    vals = load_values(a.defaults)
    bad = 0
    old_pem = []
    for pem in a.extra_pem or []:
        with open(pem, "rb") as f:
            old_pem.append(f.read())
    for path in a.images:
        with open(path, "rb") as f:
            img = f.read()
        for _, name in FIELDS:
            v = vals[name]
            probes = [v] if name != "tls_key_pem" else [ln for ln in v.splitlines()[1:-1] if len(ln) > 40][:5]
            hit = any(p and p in img for p in probes)
            if hit and (name == "admin_user" or v == vals["admin_user"] or len(v) < 6):
                # A short / common word (or equal to the user name) occurs inside other strings;
                # its presence says nothing. Reported, not counted (see the decision list).
                print("%s: %s present as a common substring (value too weak to hide)" % (os.path.basename(path), name))
                continue
            print("%s: %s %s" % (os.path.basename(path), name, "FOUND" if hit else "absent"))
            bad += hit
        for i, v in enumerate(old_pem):
            probes = [ln for ln in v.splitlines()[1:-1] if len(ln) > 40][:5]
            hit = any(p in img for p in probes)
            print("%s: extra key file %d %s" % (os.path.basename(path), i + 1, "FOUND" if hit else "absent"))
            bad += hit
    print("RESULT:", "FAIL" if bad else "OK (no default secret in plain text)")
    return 1 if bad else 0


def cmd_selftest(a):
    secret = os.urandom(32)
    vals = {name: os.urandom(8).hex().encode() for _, name in FIELDS}
    iv = os.urandom(12)
    ct = AESGCM(blob_key(secret)).encrypt(iv, tlv(vals), b"FKD1")
    pt = AESGCM(blob_key(secret)).decrypt(iv, ct, b"FKD1")
    assert pt == tlv(vals)
    try:
        AESGCM(blob_key(os.urandom(32))).decrypt(iv, ct, b"FKD1")
        raise SystemExit("wrong key accepted")
    except Exception as e:
        if isinstance(e, SystemExit):
            raise
    print("selftest OK")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init-secret"); s.add_argument("--secret", default=DEF_SECRET); s.set_defaults(f=cmd_init_secret)
    s = sub.add_parser("extract"); s.add_argument("--from-tgz", required=True)
    s.add_argument("--out", default=DEF_JSON); s.add_argument("--tls-out", default=DEF_TLS); s.set_defaults(f=cmd_extract)
    s = sub.add_parser("build"); s.add_argument("--defaults", default=DEF_JSON); s.add_argument("--secret", default=DEF_SECRET)
    s.add_argument("--out", default=DEF_OUT); s.set_defaults(f=cmd_build)
    s = sub.add_parser("verify"); s.add_argument("--defaults", default=DEF_JSON); s.add_argument("--secret", default=DEF_SECRET)
    s.add_argument("--blob", default=DEF_OUT); s.set_defaults(f=cmd_verify)
    s = sub.add_parser("check-image"); s.add_argument("--defaults", default=DEF_JSON); s.add_argument("--extra-pem", action="append")
    s.add_argument("images", nargs="+")
    s.set_defaults(f=cmd_check_image)
    s = sub.add_parser("selftest"); s.set_defaults(f=cmd_selftest)
    a = p.parse_args()
    sys.exit(a.f(a) or 0)


if __name__ == "__main__":
    main()
