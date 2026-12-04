"""Extract the ML-DSA-44 example (draft-westerbaan-dnssec-mldsa-04 s.6) and build DNSSEC wire forms.
Usage: python3 -I vectors.py <draft.txt> <out dir>. No third-party modules."""
import sys, re, base64, hashlib, json, struct, os
src, out = sys.argv[1], sys.argv[2]
t = open(src).read()
t = "\n".join(l for l in t.split("\n") if not re.match(r"^(Westerbaan & Schmieg|Internet-Draft)\s", l) and "\f" not in l)  # page headers/footers
i0 = t.index("Private-key-format:"); ex = t[i0:t.index("7.  Security Considerations", i0)]
def block(start):
    i = ex.index(start); j = ex.index(")", i); return ex[ex.index("(", i)+1:j]
seed = base64.b64decode(re.search(r"PrivateKey: (\S+)", ex).group(1))
key_b64 = "".join(block("example.com. 3600 IN DNSKEY").split())
ds_hex = "".join(block("example.com. 3600 IN DS").split())
sig_blk = block("example.com. 3600 IN RRSIG MX").split()
exp, inc, tag, signer = int(sig_blk[0]), int(sig_blk[1]), int(sig_blk[2]), sig_blk[3]
sig = base64.b64decode("".join(sig_blk[4:]))
pub = base64.b64decode(key_b64)
assert len(seed) == 32 and len(pub) == 1312 and len(sig) == 2420, (len(seed), len(pub), len(sig))
def name(n): return b"".join(bytes([len(l)]) + l.encode() for l in n.rstrip(".").split(".")) + b"\0"
def rr(owner, typ, ttl, rdata): return name(owner) + struct.pack(">HHIH", typ, 1, ttl, len(rdata)) + rdata
def keytag(rd):
    ac = sum(b << 8 if i % 2 == 0 else b for i, b in enumerate(rd)); ac += (ac >> 16) & 0xFFFF; return ac & 0xFFFF
DNSKEY, DS, MX, RRSIG = 48, 43, 15, 46
key_rd = struct.pack(">HBB", 257, 3, 18) + pub
assert keytag(key_rd) == tag == 59829
ds_digest = hashlib.sha256(name("example.com") + key_rd).hexdigest()
assert ds_digest == ds_hex, "DS digest does not match the draft"
ds_rd = struct.pack(">HBB", tag, 18, 2) + bytes.fromhex(ds_hex)
mx_rd = struct.pack(">H", 10) + name("mail.example.com")
def rrsig_head(tcov, labels, ttl, e, i, kt, sname): return struct.pack(">HBBIIIH", tcov, 18, labels, ttl, e, i, kt) + name(sname)
mx_data = rrsig_head(MX, 2, 3600, exp, inc, tag, signer) + rr("example.com", MX, 3600, mx_rd)       # RFC 4034 3.1.8.1
key_data = rrsig_head(DNSKEY, 2, 3600, exp, inc, tag, signer) + rr("example.com", DNSKEY, 3600, key_rd)
os.makedirs(out, exist_ok=True)
for f, b in [("seed.bin", seed), ("pub.bin", pub), ("mx-sig.bin", sig), ("mx-data.bin", mx_data), ("dnskey-data.bin", key_data)]:
    open(os.path.join(out, f), "wb").write(b)
json.dump({"source": "draft-westerbaan-dnssec-mldsa-04 section 6", "keytag": tag, "expiration": exp, "inception": inc,
           "pub_len": len(pub), "sig_len": len(sig), "dnskey_rdata": key_rd.hex(), "ds_rdata": ds_rd.hex(),
           "anchor_ds_rr": rr("example.com", DS, 3600, ds_rd).hex(), "mx_data": mx_data.hex(), "dnskey_data": key_data.hex(),
           "mx_sig": sig.hex(), "ds_digest_check": "sha256(owner|DNSKEY rdata) matches the draft DS"},
          open(os.path.join(out, "vectors.json"), "w"), indent=1)
print("ok: keytag", tag, "pub", len(pub), "sig", len(sig), "DS digest matches")
