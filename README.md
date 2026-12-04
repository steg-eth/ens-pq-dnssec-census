# ENS DNSSEC post-quantum census

Data and scripts behind the forum post **"PQ Guidance for v2-native DNSSEC implementation"**. Everything here can be
re-run: the DNS measurements, the onchain reads and the local gas tests.

The files in `data/` and `results/` are the run of **4 December 2026** (onchain reads pinned to block 26,550,814;
DNS answers live at query time). A re-run measures DNS as it is on that day, so some zones may differ.

In this run every TLD figure in the post reproduces exactly. Imported names moved slightly against the earlier
4 December pass: 1,144 validate (earlier 1,145), and 164 sign with an RSA key under 2,048 bits (earlier 163). The
extra one is `xqz.ca`: it served no DNSKEY to the algorithm pass at 22:27Z and a DNSKEY set signed with 1,024-bit
keys to the key pass at 22:33Z, with no DS at its parent, so it does not validate.

## Claim → file

| Claim in the post | File |
|---|---|
| 1,294 TLDs on the current suffix list, by signing algorithm (907 alg 8, 229 alg 13, 42 both, 25 alg 10, 2 alg 7, 2 Ed25519, 1 alg 14, 56 unsigned, 21 NXDOMAIN, 9 not validating) | `results/tld-algorithm-buckets.csv` (chart data), `results/tld-algorithm-distribution.csv` (per TLD), `results/tlds-by-algorithm.png`, `census/5-chart.py` |
| RSA signing keys under 2,048 bits, by zone; no measured zone signs below 1,024 | `results/rsa-signing-keys.csv`, `results/no-dnskey-answer.csv` (zones whose keys are unknown), `results/summary.md` §2 |
| Zones that rely on a SHA-1 DS alone | `results/sha1-ds-only.csv` |
| TLDs that sign with algorithm 7 | `results/alg5-alg7-zones.csv` |
| What each oracle accepts (algorithms, digests, root anchors) | `results/oracle-coverage.md`, `oracle/coverage.py` |
| ML-DSA-44 parses through the oracle (1,316-byte key, 2,420-byte signature, 8,192-byte cap); one verification about 1.27M gas | `pq-sizes/` (`test/PqSizes.t.sol`, `test/KeytagCap.t.sol`, `test/PqSizesMLDSA.t.sol`, `results/`) |
| Imported names: algorithm buckets | `results/imported-algorithm-buckets.csv` |

`data/`: the inputs and raw per-zone rows (`zones.jsonl`, `claims.jsonl`, `signing-algs.jsonl`,
`signing-keys.jsonl`, and the `*-meta.json` run metadata with checksums of the raw DNS answers, which are not committed).

## Prerequisites

- Linux with `unbound` (1.19), `dig` (BIND 9.18), and the root trust anchor at `/usr/share/dns/root.key` (Debian/Ubuntu
  package `dns-root-data`; or set `ROOT_KEY`). Tested on Ubuntu 24.04.
- Node.js 22 or later (no npm packages). Python 3.11 or later; `matplotlib` for the chart only.
- Foundry (`forge` 1.5) for `pq-sizes/`.
- `ETH_RPC_URL`: an Ethereum mainnet RPC with archive state and `eth_getLogs` from block 0. Only `census/1-zones.mjs`
  and `oracle/coverage.py` use it.

## Re-run

```sh
# 1. Zone list: Claim events of both ENS DNS registrars, the current public suffix list, root-zone TLDs.
#    Onchain reads at block 26,550,814 plus one root-zone AXFR. About 85 s, about 1,300 RPC requests.
export ETH_RPC_URL=...            # your own endpoint (archive state, eth_getLogs from block 0)
node census/1-zones.mjs data

# 2. DNS passes (Linux with unbound, dig, root trust anchor). They start their own local validating unbound.
node census/2-signing-algs.mjs data/zones.jsonl data     # signing algorithms, +cd retry; about 3 min
node census/3-signing-keys.mjs data/zones.jsonl data     # signing keys, RSA sizes, DS records; about 6 min

# 3. Result tables and chart (Python 3.11+; matplotlib for the chart only).
python3 census/4-derive.py data results                   # prints results/summary.md
python3 census/5-chart.py results                         # results/tlds-by-algorithm.png

# 4. Oracle coverage at a pinned block: about 5 s, 1,026 eth_call requests.
python3 oracle/coverage.py 26550814 > results/oracle-coverage.md

# 5. ML-DSA-44 sizes and gas (local Foundry, no chain access). About 1 min including compilation.
cd pq-sizes
git clone https://github.com/foundry-rs/forge-std lib/forge-std && git -C lib/forge-std checkout 15b2df92a05d4d2f76a06653872fefb287e0e01c
forge test -vv                      # parse test: 1,316-byte key and 2,420-byte signature reach the verifier; 8,192-byte cap
FOUNDRY_PROFILE=fb forge test -vv   # Fireblocks verifier: one verify() of the draft's MX RRSIG = 1,271,526 gas
```

**Cost.** Steps 1 and 4 make about 2,300 RPC requests in total. That is a few cents at typical paid-provider rates,
well under the ~$0.30 budgeted for the original census, which also traced a year of oracle calls.
**Time.** About 10 minutes end to end. Steps 2 and 3 run sequentially on purpose (see the pitfalls below).

## Measurement pitfalls

1. **Resolver overload.** On the first run (3 December), 141 imported zones that do validate answered SERVFAIL or
   TIMEOUT. That run used 16 concurrent workers through one local unbound, a 5 s timeout and no retry, and covered
   3,478 zones in 61 s. Fix: low concurrency (6 for the algorithm pass, 3 for the key pass), `+time=8 +tries=3`, and
   one retry after 2 s on SERVFAIL or TIMEOUT. Zones that still SERVFAIL are asked again with `+cd`, to tell "signed
   but not validating" from "no answer".
2. **`dig` reads some TLDs as keywords.** Given a bare `in`, `ch`, `mx`, `md`, `mg` or `mr`, `dig` reads it as a
   query class or record type, not a name, so those six TLDs were mis-measured (`mx` signs with a 1,024-bit key). Fix:
   every name is passed fully qualified, with a trailing dot.

## Licence

MIT for this repository's code (`LICENSE`). Third-party code keeps its licence:
- `pq-sizes/src/ens/`: ENS `ens-contracts` at `e2287fc`, MIT (`pq-sizes/src/ens/LICENSE.txt`).
- `pq-sizes/lib/buffer/`: `@ensdomains/buffer` 0.1.3, BSD-2-Clause.
- `pq-sizes/lib/oz5/`: OpenZeppelin Contracts 5.1.0 (`Ownable`, `Context`), MIT.
- `pq-sizes/vectors/fb/`: bytecode and Keccak helper of **Fireblocks' `evm-ml-dsa-verifier`**
  (github.com/fireblocks-labs/evm-ml-dsa-verifier, commit `cca262b`), MIT, licence in that folder. It is unaudited
  research code and is used here only to measure gas. Credit for the verifier goes to Fireblocks.
- The ML-DSA-44 test vectors come from `draft-westerbaan-dnssec-mldsa-04` (IETF).
