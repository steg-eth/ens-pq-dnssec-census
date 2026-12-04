# ML-DSA-44 sizes through the pending DNSSEC oracle (local test, 2026-12-04)

Local Foundry test only. No mainnet or testnet transaction. Question: does the pending oracle
(`ens-contracts` `e2287fceb943ba06f4cace5c53bb01fa5c7521f1`, `DNSSECImpl`) accept ML-DSA-44 DNSKEYs (1,312-byte public key)
and RRSIGs (2,420-byte signature), and what calldata and gas does a proof cost?

## Result

| Question | Answer |
|---|---|
| Does the oracle's parsing accept ML-DSA-44 keys and signatures? | **Yes.** It has no length limit on keys or signatures that ML-DSA-44 hits. The stub for algorithm 18 receives the full DNSKEY RDATA (**1,316 bytes** = 4 + 1,312), the signed data, and the **2,420-byte** signature, byte for byte (`test_draftVectors_stubReceivesFullSizes`, `test_draftVectors_exactCalldataToVerifier`). |
| Any size-related revert? | **None.** The only size check on this path is `RRUtils.computeKeytag`: `require(data.length <= 8192, "Long keys not permitted")`, on the DNSKEY RDATA. ML-DSA-44 RDATA is 1,316 bytes. The per-lane sums in that function also stay below 2^16 up to 8,192 bytes. The DS check is real (`SHA256Digest`), and a wrong DS digest is still rejected (`test_draftVectors_wrongDSRejected`). |
| One signed RRset (draft vectors, stub verifier) | DNSKEY RRset checked against the draft's DS: **4,068 calldata bytes**, 61,428 calldata gas (EIP-7623 floor 153,570), **111,517 execution gas**. The MX RRset after it adds 2,688 calldata bytes and 60,312 execution gas. |
| Chain root → TLD → domain, all ML-DSA-44, verification excluded (stub) | See the table below: **20,100 to 24,068 calldata bytes**, **0.84M to 1.02M transaction gas** before the registrar's own work. |
| Real verification (optional, Fireblocks verifier, **unaudited research code**) | One `verify()` of the draft's MX RRSIG: **1,271,526 gas**. Whole chain through the oracle: **9.09M** (one key per zone) to **10.44M** (KSK + ZSK) execution gas. A tampered signature is rejected. |

### Chains (6 signed RRsets: DNSKEY `.`, DS `test`, DNSKEY `test`, DS `example.test`, DNSKEY `example.test`, TXT `_ens.example.test`)

| Chain | Calldata bytes | Calldata gas (EIP-2028) | EIP-7623 floor | Oracle execution, stub verifier | Tx estimate without verification* | Oracle execution, real verifier | Tx estimate with real verification* |
|---|---:|---:|---:|---:|---:|---:|---:|
| one key per zone (`csk`) | 20,100 | 304,284 | 760,710 | 511,799 | ~837,000 | 9,089,069 | ~9.41M |
| KSK + ZSK per zone (`ksk-zsk`), the realistic case | 24,068 | 368,264 | 920,660 | 630,625 | ~1,020,000 | 10,444,527 | ~10.83M |

\* 21,000 + max(calldata gas + execution, floor). This counts a direct call to `verifyRRSet`. A `proveAndClaim` through
the DNS registrar adds its own work. In the KSK + ZSK case each DNSKEY RRset carries two keys (2,673 to 2,712 bytes), and
the oracle still calls the verifier once per RRset, because it checks the key tag before it calls the verifier.
Per-step figures are in `results/stub-run.txt` (cumulative execution gas for the first n RRsets).

## What was run

- **Vectors** (`script/vectors.py`). These come from the `draft-westerbaan-dnssec-mldsa-04` §6 example (draft text SHA-256
  `d2e00348cdef7809679ae1871690311ef09fbeb14e506d6a310adbf97bcbf1e2`). The key tag is 59829. The DS digest
  recomputes to the draft's value. OpenSSL 4.1.0 derives the same public key from the draft's seed, verifies the draft's
  MX RRSIG, and reproduces it byte for byte with deterministic signing.
- **Added signature** (`script/chain.py`). The draft gives no RRSIG over the DNSKEY RRset, so the chain could not start
  from the draft's DS. This script signs the DNSKEY RRset with the draft's key, in the same validity window, with
  deterministic ML-DSA. The MX RRSIG is the draft's own.
- **Synthetic chains** (`script/chain.py`). Test-only keys (seed = SHA-256 of a fixed label) sign a root → `test` →
  `example.test` chain and a TXT at `_ens.example.test`. All signatures are real ML-DSA-44. The generated files
  reproduce byte for byte.
- **Oracle.** The `e2287fc` sources are compiled as deployed: solc 0.8.26, optimizer 1,000,000 runs, `paris`. Digest
  type 2 is the real `SHA256Digest`. Algorithm 18 is a stub that returns true (`StubTrue`). `StubLengths` reverts with
  the lengths it receives, because `verify` is a STATICCALL and cannot store them.
  - `RSASHA1Algorithm.sol` and `SHA1Digest.sol` are left out: they need `@ensdomains/solsha1` and are not used here.
- **Gas measurement.** Execution gas is one STATICCALL to the oracle with pre-encoded calldata, on a warm account. It
  excludes the 21,000 base cost, calldata gas and encoding. Foundry `1.5.0-stable` (`results/forge-version.txt`).
- **Real verifier** (optional). The verifier is `fireblocks-labs/evm-ml-dsa-verifier` at
  `cca262b537a5ac2ee55efb427e5c61de0308e566` (MIT; licence in `vectors/fb/`).
  - **It is unaudited research code**, used here only to measure gas.
  - It needs a pre-expanded key: each 1,312-byte key goes through its `prepare/prepare.py`, which outputs a
    20,545-byte data contract.
  - A test-only adapter (`MLDSA44Adapter`) maps keccak256(public key) to that contract. This is glue for the test, not
    a design proposal. The verifier's README puts publishing one key blob at about 4.11M gas.
  - The verifier targets `osaka`, so this suite runs in its own profile.
  - The verifier's bytecode was built from that commit with its own settings (solc 0.8.30, via-IR). The test uses that
    bytecode, the helper runtime, and the key blobs as committed files.

## Run

```sh
git clone https://github.com/foundry-rs/forge-std lib/forge-std && git -C lib/forge-std checkout 15b2df92a05d4d2f76a06653872fefb287e0e01c
forge test -vv                         # oracle with stub verifier (6 tests) + 8,192-byte cap (3 tests)
FOUNDRY_PROFILE=fb forge test -vv      # Fireblocks verifier (4 tests) + per-RRset breakdown (6 tests)
```

To regenerate the vectors (needs OpenSSL >= 3.5):
1. Run `python3 -I script/vectors.py <draft.txt> <dir>`.
2. Run `openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:<seed hex> -out <dir>/sk.pem`.
3. Run `python3 -I script/chain.py <dir>`.

Vendored here: the `e2287fc` oracle subset (MIT), `@ensdomains/buffer` 0.1.3 `Buffer.sol` (BSD-2-Clause), and
OpenZeppelin 5.1.0 `Ownable` and `Context` (MIT).

## Breakdown of the 6-RRset chains (added 2026-12-04)

`test/PqSizesBreakdown.t.sol` (profile `fb`) measures, for each RRset:
- the oracle with the real verifier;
- the oracle with a stub, in the same build;
- one direct `verify()` of that RRset with its key.

Output: `results/breakdown-run.txt`. The chain runs **6 verifications, one per RRset**. Their cost depends on the
length of the signed data, because the verifier hashes the message:

| RRset | Signed data | Verification (in oracle) |
|---|---:|---:|
| DNSKEY, KSK + ZSK (2 keys) | 2,673–2,712 bytes | about 2.05M |
| DNSKEY, one key | 1,346–1,372 bytes | about 1.64M |
| DS or TXT | 71–106 bytes | about 1.26M |

The 1.27M figure above is the draft's short MX RRset, so it is the small-message case. These are warm-account
figures: the test runs all prefixes in one transaction. The cold run in `real-verify-run.txt` is about 38k higher in
total.
