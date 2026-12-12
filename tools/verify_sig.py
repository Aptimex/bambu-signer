#!/usr/bin/env python3
# Verify a captured Bambu MQTT signed publish (RSA-SHA256/PKCS#1v1.5) against the
# app leaf public key. Signed bytes = '{' + on-wire bytes from the "print" key to
# end (no canonicalization). Usage: verify_sig.py <signed.jsonl> <app_cert_install.jsonl-with-app_cert>
import json, base64, re, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

signed_file, appcert_src = sys.argv[1], sys.argv[2]
app_cert = None
for line in open(appcert_src):
    pl = line.split("\t",1)[-1]
    try: j = json.loads(pl)
    except: continue
    s = j.get("security", {})
    if s.get("command") == "app_cert_install" and s.get("app_cert"):
        app_cert = s["app_cert"]; break
leaves = {}
for p in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", app_cert, re.S):
    c = x509.load_pem_x509_certificate(p.encode())
    leaves[format(c.serial_number,"x") + c.issuer.rfc4514_string()] = c

ok = tot = 0
for line in open(signed_file):
    msg = line.split("\t",1)[-1].rstrip("\n")
    if "sign_string" not in msg: continue
    tot += 1
    hdr = json.loads(msg)["header"]
    sig = base64.b64decode(hdr["sign_string"])
    signed = ("{" + msg[msg.index('"print"'):]).encode()
    cert = leaves.get(hdr["cert_id"])
    try:
        cert.public_key().verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        assert len(signed) == hdr["payload_len"]
        ok += 1
    except Exception as e:
        print("FAIL:", e)
n = cert.public_key().public_numbers().n if tot else 0
print(f"verified {ok}/{tot}  modulus={format(n,'x')[:24]}... e=65537" if tot else "no signed msgs")
