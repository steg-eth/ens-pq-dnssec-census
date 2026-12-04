#!/usr/bin/env python3
"""census/4-derive.py: turn the raw census rows into the result tables. Standard library only.

Usage: python3 census/4-derive.py <data dir> <results dir>
Reads  <data dir>/zones.jsonl, claims.jsonl, signing-algs.jsonl, signing-keys.jsonl
Writes <results dir>/tld-algorithm-distribution.csv   one row per current-suffix-list TLD, with its bucket
       <results dir>/tld-algorithm-buckets.csv        bucket counts (the chart's data)
       <results dir>/imported-algorithm-buckets.csv   the same for imported names (zones and claims)
       <results dir>/rsa-signing-keys.csv             every zone that signs with an RSA key, smallest signing key
       <results dir>/no-dnskey-answer.csv             zones whose DNSKEY query gave no answer (keys unknown)
       <results dir>/sha1-ds-only.csv                 zones whose DS set is SHA-1 (digest type 1) only
       <results dir>/alg5-alg7-zones.csv              zones that sign with algorithm 5 or 7
       <results dir>/summary.md                       the figures, per claim
"""
import collections, csv, json, os, sys

DATA, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
rd = lambda f: [json.loads(l) for l in open(os.path.join(DATA, f)) if l.strip()]
ZONES = {z["zone"]: z["sources"] for z in rd("zones.jsonl")}
CLAIMS = collections.Counter(c["name"] for c in rd("claims.jsonl"))
ALG = {r["name"]: r for r in rd("signing-algs.jsonl")}
KEYS = {r["zone"]: r for r in rd("signing-keys.jsonl")}
POPS = [("current-suffix-list TLD", "suffix-list-current"), ("imported", "imported")]
AN = {14: "alg 14 (ECDSA P-384)", 15: "alg 15 (Ed25519)", 16: "alg 16 (Ed448)"}
VALID = ("alg", "other")  # bucket prefixes that mean "validates"


def bucket(n):
    r = ALG[n]
    st = r["dnskey_status"]
    if st == "NXDOMAIN":
        return "NXDOMAIN"
    if st == "SERVFAIL":
        c = r.get("cd")
        if c and c["dnskey_status"] == "NOERROR" and c["signing_algs"]:
            return "signed but not validating"
        if c and c["dnskey_status"] == "NOERROR":
            return "signed but not validating (DS at parent, no DNSKEY served)"
        return "no answer (servers fail or refuse, even with CD)"
    if st != "NOERROR":
        return f"no answer ({st})"
    a = r["signing_algs"]
    if not a:
        return "unsigned" if r["apex"] else "no zone of its own (name inside parent zone)"
    if not r["ad"]:
        return "signed but not validating"
    if a in ([5], [7], [5, 7]):
        return "alg 5/7"
    if a == [8]:
        return "alg 8"
    if a == [13]:
        return "alg 13"
    if a == [10]:
        return "alg 10"
    return "other: " + " + ".join(AN.get(x, f"alg {x}") for x in a)


def write(name, header, rows):
    with open(os.path.join(OUT, name), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


members = {p: sorted(z for z, s in ZONES.items() if tag in s) for p, tag in POPS}
S = ["# Census results\n"]

# 1. Algorithm distribution
tld = [(z, bucket(z), "+".join(map(str, ALG[z]["signing_algs"])), ALG[z]["dnskey_status"], str(ALG[z]["ad"]).lower()) for z in members["current-suffix-list TLD"]]
write("tld-algorithm-distribution.csv", ["tld", "bucket", "signing_algs", "dnskey_status", "validated_ad"], tld)
tb = collections.Counter(b for _, b, *_ in tld)
write("tld-algorithm-buckets.csv", ["bucket", "tlds"], tb.most_common())
imp = collections.Counter(bucket(z) for z in members["imported"])
impc = collections.Counter()
for z in members["imported"]:
    impc[bucket(z)] += CLAIMS[z]
write("imported-algorithm-buckets.csv", ["bucket", "zones", "claims"], [(b, n, impc[b]) for b, n in imp.most_common()])
S.append(f"## 1. Algorithm distribution\n\nCurrent-suffix-list TLDs: **{len(tld)}**. Imported names: **{len(members['imported'])}** zones, "
         f"{sum(CLAIMS[z] for z in members['imported'])} claims.\n\n| Bucket | TLDs | Imported zones |\n|---|---:|---:|")
for b in sorted(set(tb) | set(imp), key=lambda b: (-tb[b], -imp[b])):
    S.append(f"| {b} | {tb[b]} | {imp[b]} |")
S.append(f"| **Validating** | {sum(n for b, n in tb.items() if b.startswith(VALID))} | {sum(n for b, n in imp.items() if b.startswith(VALID))} |")

# 2. RSA signing keys
rows, weak = [], collections.defaultdict(list)
for p, _ in POPS:
    for z in members[p]:
        k = KEYS[z]
        if k["signing_min_rsa_bits"] is None:
            continue
        ksk = any(s["bits"] is not None and s["bits"] < 2048 for s in k["dnskey_rrset_signers"])
        ds = any(d["matched"] and d["bits"] is not None and d["bits"] < 2048 for d in k["ds"])
        rows.append((p, z, k["signing_min_rsa_bits"], k["class"], str(ksk).lower(), str(ds).lower(), "+".join(map(str, k["signing_algs"]))))
        if k["signing_min_rsa_bits"] < 2048:
            weak[p].append((z, ksk, ds))
write("rsa-signing-keys.csv", ["population", "zone", "smallest_signing_rsa_bits", "class", "weak_key_signs_dnskey_rrset", "ds_points_to_weak_key", "signing_algs"], rows)
below1024 = [r for r in rows if r[2] < 1024]
S.append("\n## 2. RSA signing keys under 2,048 bits\n\n| Population | Sign with RSA < 2,048 | of which weak key signs the DNSKEY RRset | DS points to a weak key | Sign with RSA < 1,024 |\n|---|---:|---:|---:|---:|")
for p, _ in POPS:
    w = weak[p]
    S.append(f"| {p} | {len(w)} | {sum(x[1] for x in w)} | {sum(x[2] for x in w)} | {sum(1 for r in below1024 if r[0] == p)} |")
S.append(f"\nZones with a weak DNSKEY-set signer: **{sum(x[1] for p in weak for x in weak[p])}**. Imported names whose DS points to a weak key: "
         f"{', '.join(x[0] for x in weak['imported'] if x[2]) or 'none'}.")
noans = [(p, z, KEYS[z]["dnskey_status"]) for p, _ in POPS for z in members[p] if KEYS[z]["dnskey_status"] != "NOERROR"]
write("no-dnskey-answer.csv", ["population", "zone", "dnskey_status"], noans)
na = collections.Counter((p, s) for p, _, s in noans)
S.append("\nZones whose DNSKEY query gave no answer, so their keys are unknown (`no-dnskey-answer.csv`): " +
         "; ".join(f"{p} {s} {n}" for (p, s), n in sorted(na.items())) + ".")

# 3. SHA-1-DS-only
sha = [(p, z, "+".join(map(str, KEYS[z]["ds_digest_types"]))) for p, _ in POPS + [("root TLD", "root-tld")] for z in sorted(z for z, s in ZONES.items() if _ in s) if KEYS[z]["sha1_ds_only"]]
write("sha1-ds-only.csv", ["population", "zone", "ds_digest_types"], sha)
S.append("\n## 3. Zones whose DS set is SHA-1 only\n")
for p in dict.fromkeys(x[0] for x in sha):
    S.append(f"- {p}: {', '.join(z for q, z, _ in sha if q == p)}")
anysha = {p: [z for z in sorted(z for z, s in ZONES.items() if tag in s) if 1 in KEYS[z]["ds_digest_types"]] for p, tag in POPS + [("root TLD", "root-tld")]}
S.append("- Any SHA-1 DS: " + "; ".join(f"{p} {len(v)}" for p, v in anysha.items()))

# 4. Algorithm 5 / 7
a57 = [(",".join(s for s in ZONES.get(n, ["ancestor of an imported name"])), n, "+".join(map(str, r["signing_algs"])))
       for n, r in sorted(ALG.items()) if set(r["signing_algs"]) & {5, 7}]
write("alg5-alg7-zones.csv", ["sources", "zone", "signing_algs"], a57)
S.append("\n## 4. Zones that sign with algorithm 5 or 7\n")
S.append("\n".join(f"- {z} (algorithms {a}; {s})" for s, z, a in a57) or "- none")
S.append(f"\nZones that sign with algorithm 5: {sum(1 for _, _, a in a57 if '5' in a.split('+'))}.")

open(os.path.join(OUT, "summary.md"), "w").write("\n".join(S) + "\n")
print("\n".join(S))
