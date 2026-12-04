# Census results

## 1. Algorithm distribution

Current-suffix-list TLDs: **1294**. Imported names: **2021** zones, 2242 claims.

| Bucket | TLDs | Imported zones |
|---|---:|---:|
| alg 8 | 907 | 181 |
| alg 13 | 229 | 961 |
| unsigned | 56 | 416 |
| other: alg 8 + alg 13 | 42 | 0 |
| alg 10 | 25 | 0 |
| NXDOMAIN | 21 | 372 |
| signed but not validating | 9 | 48 |
| other: alg 15 (Ed25519) | 2 | 2 |
| alg 5/7 | 2 | 0 |
| other: alg 14 (ECDSA P-384) | 1 | 0 |
| no answer (servers fail or refuse, even with CD) | 0 | 21 |
| signed but not validating (DS at parent, no DNSKEY served) | 0 | 16 |
| no zone of its own (name inside parent zone) | 0 | 4 |
| **Validating** | 1208 | 1144 |

## 2. RSA signing keys under 2,048 bits

| Population | Sign with RSA < 2,048 | of which weak key signs the DNSKEY RRset | DS points to a weak key | Sign with RSA < 1,024 |
|---|---:|---:|---:|---:|
| current-suffix-list TLD | 832 | 19 | 0 | 0 |
| imported | 164 | 18 | 4 | 0 |

Zones with a weak DNSKEY-set signer: **37**. Imported names whose DS points to a weak key: benwoodall.com, corcoran.online, lchuat.com, quip.network.

Zones whose DNSKEY query gave no answer, so their keys are unknown (`no-dnskey-answer.csv`): current-suffix-list TLD NXDOMAIN 21; imported NXDOMAIN 372; imported SERVFAIL 40.

## 3. Zones whose DS set is SHA-1 only

- current-suffix-list TLD: firmdale, gdn
- imported: goodboylabs.com, rides.vn, satori.lol, yanis.gr
- root TLD: firmdale, gdn
- Any SHA-1 DS: current-suffix-list TLD 8; imported 11; root TLD 12

## 4. Zones that sign with algorithm 5 or 7

- gd (algorithms 7; suffix-list-current,root-tld)
- la (algorithms 7; suffix-list-current,root-tld)
- xn--q7ce6a (algorithms 7; root-tld)

Zones that sign with algorithm 5: 0.
