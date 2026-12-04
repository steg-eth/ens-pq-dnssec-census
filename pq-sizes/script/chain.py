"""Build signed ML-DSA-44 DNSSEC inputs for the DNSSECImpl test (OpenSSL >= 3.5 does ML-DSA; deterministic signing).
Usage: python3 -I chain.py <vectors dir>   (reads vectors.json + sk.pem from vectors.py; writes draft-input.json, chain-*.json)
1) draft: the draft's example.com key; adds an RRSIG over its own DNSKEY RRset (same validity window, deterministic) so the
   chain can start from the draft's DS; the MX RRSIG is the draft's own.
2) chain: root -> test -> example.test, TXT at _ens.example.test, all ML-DSA-44. Seeds = sha256(label); test-only keys.
   'csk': one key per zone. 'ksk-zsk': KSK (257) signs the DNSKEY RRset, ZSK (256) signs DS/TXT, two keys per RRset."""
import sys, os, json, struct, hashlib, subprocess, tempfile
D = sys.argv[1]; V = json.load(open(os.path.join(D, "vectors.json")))
DNSKEY, DS, TXT, MX = 48, 43, 16, 15
def name(n):
    n = n.rstrip("."); return (b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) if n else b"") + b"\0"
def labels(n): n = n.rstrip("."); return 0 if not n else len(n.split("."))
def rr(owner, typ, ttl, rd): return name(owner) + struct.pack(">HHIH", typ, 1, ttl, len(rd)) + rd
def keytag(rd):
    ac = sum(b << 8 if i % 2 == 0 else b for i, b in enumerate(rd)); ac += (ac >> 16) & 0xFFFF; return ac & 0xFFFF
def openssl(*a, inp=None): return subprocess.run(["openssl", *a], input=inp, capture_output=True, check=True).stdout
class Key:
    def __init__(s, label, flags, pem=None):
        s.pem = pem or os.path.join(D, f"sk-{label}.pem")
        if not pem: openssl("genpkey", "-algorithm", "ML-DSA-44", "-pkeyopt", "hexseed:" + hashlib.sha256(label.encode()).hexdigest(), "-out", s.pem)
        pub = openssl("pkey", "-in", s.pem, "-pubout", "-outform", "DER")[-1312:]
        s.rd = struct.pack(">HBB", flags, 3, 18) + pub; s.tag = keytag(s.rd)
    def sign(s, data):
        with tempfile.NamedTemporaryFile() as f:
            f.write(data); f.flush()
            sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", s.pem, "-in", f.name, "-pkeyopt", "deterministic:1")
        assert len(sig) == 2420; return sig
def signed(owner, typ, rds, key, signer, exp, inc, ttl=3600):
    head = struct.pack(">HBBIIIH", typ, 18, labels(owner), ttl, exp, inc, key.tag) + name(signer)
    data = head + b"".join(rr(owner, typ, ttl, rd) for rd in sorted(rds))   # RFC 4034 3.1.8.1, canonical RDATA order
    return {"rrset": data.hex(), "sig": key.sign(data).hex(), "what": f"{typ} {owner or '.'}"}
def ds_rd(owner, k): return struct.pack(">HBB", k.tag, 18, 2) + hashlib.sha256(name(owner) + k.rd).digest()

# 1) draft vectors
dk = Key(None, 257, pem=os.path.join(D, "sk.pem")); assert dk.rd.hex() == V["dnskey_rdata"]
e, i = V["expiration"], V["inception"]
d0 = signed("example.com", DNSKEY, [dk.rd], dk, "example.com", e, i)
assert d0["rrset"] == V["dnskey_data"]
d1 = {"rrset": V["mx_data"], "sig": V["mx_sig"], "what": "15 example.com (draft RRSIG)"}
json.dump({"anchors": V["anchor_ds_rr"], "now": (e + i) // 2, "input": [d0, d1], "keyrdata_len": len(dk.rd), "pub_len": 1312, "sig_len": 2420},
          open(os.path.join(D, "draft-input.json"), "w"), indent=1)

# 2) chains
INC, EXP = 1764547200, 1767225600   # 2025-12-01 .. 2026-01-01 (test clock is set inside the window)
s = b"a=0x1111111111111111111111111111111111111111"; txt = bytes([len(s)]) + s   # one character-string
for mode in ("csk", "ksk-zsk"):
    zones = ["", "test", "example.test"]; K = {}
    for z in zones:
        ksk = Key(f"pq-sizes {mode} {z or 'root'} ksk", 257)
        zsk = ksk if mode == "csk" else Key(f"pq-sizes {mode} {z or 'root'} zsk", 256)
        K[z] = (ksk, zsk)
    anchors = rr("", DS, 3600, ds_rd("", K[""][0]))
    inp = []
    for n, z in enumerate(zones):
        ksk, zsk = K[z]; keys = [ksk.rd] if ksk is zsk else [ksk.rd, zsk.rd]
        inp.append(signed(z, DNSKEY, keys, ksk, z, EXP, INC))
        if n + 1 < len(zones):
            child = zones[n + 1]; inp.append(signed(child, DS, [ds_rd(child, K[child][0])], zsk, z, EXP, INC))
    inp.append(signed("_ens.example.test", TXT, [txt], K["example.test"][1], "example.test", EXP, INC))
    json.dump({"anchors": anchors.hex(), "now": (INC + EXP) // 2, "input": inp}, open(os.path.join(D, f"chain-{mode}.json"), "w"), indent=1)
    print(mode, [(x["what"], len(x["rrset"]) // 2, len(x["sig"]) // 2) for x in inp])
print("draft", [(x["what"], len(x["rrset"]) // 2, len(x["sig"]) // 2) for x in (d0, d1)])
