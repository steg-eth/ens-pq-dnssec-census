#!/usr/bin/env python3
"""oracle/coverage.py: which DNSSEC algorithms, digests and root trust anchors each ENS DNSSEC oracle accepts.

Reads algorithms(n) and digests(n) for n = 0..255, and anchors(), on the live oracle 0x0fc3…30c5 and the oracle in
executable proposal 102159…377534 (0x668a…62aa), at a pinned block. Standard library only.

Usage: ETH_RPC_URL=… python3 oracle/coverage.py [block] > results/oracle-coverage.md
       (default block 26550814, the census cutoff; needs an archive node for old blocks)
"""
import json, os, sys, urllib.request

RPC = os.environ["ETH_RPC_URL"]
BLOCK = int(sys.argv[1]) if len(sys.argv) > 1 else 26550814
ORACLES = {"live (0x0fc3…30c5)": "0x0fc3152971714e5ed7723fafa650f86a4baf30c5",
           "proposal 102159… (0x668a…62aa)": "0x668ad4467129d49ecbe6274d95197797c0e262aa"}
SEL = {"algorithms": "0xc327deef", "digests": "0x73cc48a6", "anchors": "0x98d35f20"}
ALG = {5: "RSA/SHA-1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSA/SHA-256", 10: "RSA/SHA-512", 13: "ECDSA P-256", 14: "ECDSA P-384",
       15: "Ed25519", 16: "Ed448", 18: "ML-DSA-44", 19: "MTL-ML-DSA-44"}
DIG = {1: "SHA-1", 2: "SHA-256", 4: "SHA-384"}
KSK = {19036: "KSK-2010", 20326: "KSK-2017", 38696: "KSK-2024"}
requests = 0


def batch(calls):
    global requests
    out = []
    for i in range(0, len(calls), 100):
        body = [{"jsonrpc": "2.0", "id": j, "method": "eth_call", "params": [{"to": to, "data": data}, hex(BLOCK)]}
                for j, (to, data) in enumerate(calls[i:i + 100])]
        req = urllib.request.Request(RPC, json.dumps(body).encode(), {"content-type": "application/json", "user-agent": "census"})
        res = sorted(json.load(urllib.request.urlopen(req, timeout=60)), key=lambda r: r["id"])
        requests += len(body)
        for r in res:
            if "error" in r:
                raise SystemExit(f"eth_call error: {r['error']}")
            out.append(r["result"])
    return out


def anchors(hexdata):
    b = bytes.fromhex(hexdata[2:])
    off = int.from_bytes(b[0:32], "big")
    n = int.from_bytes(b[off:off + 32], "big")
    d, i, out = b[off + 32:off + 32 + n], 0, []
    while i < len(d):
        while d[i] != 0:
            i += 1 + d[i]
        i += 1
        rtype, rdlen = int.from_bytes(d[i:i + 2], "big"), int.from_bytes(d[i + 8:i + 10], "big")
        rdata = d[i + 10:i + 10 + rdlen]
        i += 10 + rdlen
        if rtype == 43:  # DS
            tag = int.from_bytes(rdata[0:2], "big")
            out.append(f"{tag} ({KSK.get(tag, 'unknown')}, alg {rdata[2]}, digest {rdata[3]})")
    return out


u8 = lambda n: f"{n:064x}"
res = {}
for label, addr in ORACLES.items():
    calls = [(addr, SEL["algorithms"] + u8(n)) for n in range(256)] + [(addr, SEL["digests"] + u8(n)) for n in range(256)] + [(addr, SEL["anchors"])]
    r = batch(calls)
    addr_of = lambda x: "0x" + x[-40:] if int(x, 16) else None
    res[label] = {"alg": {n: addr_of(r[n]) for n in range(256)}, "dig": {n: addr_of(r[256 + n]) for n in range(256)}, "anchors": anchors(r[512])}

labels = list(ORACLES)
print(f"# ENS DNSSEC oracle coverage at block {BLOCK:,}\n")
print("Read with `algorithms(uint8)`, `digests(uint8)` (n = 0..255) and `anchors()`. Blank = zero address (not supported).\n")
print("| Entry | " + " | ".join(labels) + " |\n|---|" + "---|" * len(labels))
algs = sorted(set(ALG) | {n for l in labels for n, a in res[l]["alg"].items() if a})
for n in algs:
    print(f"| Algorithm {n} ({ALG.get(n, '?')}) | " + " | ".join(res[l]["alg"][n] or "" for l in labels) + " |")
digs = sorted(set(DIG) | {n for l in labels for n, a in res[l]["dig"].items() if a})
for n in digs:
    print(f"| Digest {n} ({DIG.get(n, '?')}) | " + " | ".join(res[l]["dig"][n] or "" for l in labels) + " |")
print("| Root trust anchors (DS key tags) | " + " | ".join("; ".join(res[l]["anchors"]) for l in labels) + " |")
others = {l: [n for n, a in res[l]["alg"].items() if a and n not in ALG] for l in labels}
extra = "; ".join(f"{l}: {v}" for l, v in others.items() if v) or "none"
print(f"\nOther algorithm numbers with a contract: {extra}. eth_call requests: {requests}.")
