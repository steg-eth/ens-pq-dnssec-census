# ENS DNSSEC oracle coverage at block 26,550,814

Read with `algorithms(uint8)`, `digests(uint8)` (n = 0..255) and `anchors()`. Blank = zero address (not supported).

| Entry | live (0x0fc3…30c5) | proposal 102159… (0x668a…62aa) |
|---|---|---|
| Algorithm 5 (RSA/SHA-1) | 0x58e0383e21f25dab957f6664240445a514e9f5e8 | 0x58e0383e21f25dab957f6664240445a514e9f5e8 |
| Algorithm 7 (RSASHA1-NSEC3-SHA1) | 0x58e0383e21f25dab957f6664240445a514e9f5e8 | 0x58e0383e21f25dab957f6664240445a514e9f5e8 |
| Algorithm 8 (RSA/SHA-256) | 0xaee0e2c4d5ab2fc164c8b0cc8d3118c1c752c95e | 0xaee0e2c4d5ab2fc164c8b0cc8d3118c1c752c95e |
| Algorithm 10 (RSA/SHA-512) |  |  |
| Algorithm 13 (ECDSA P-256) | 0xb091c4f6fac16edda5ee1e0f4738f80011905878 | 0xb091c4f6fac16edda5ee1e0f4738f80011905878 |
| Algorithm 14 (ECDSA P-384) |  |  |
| Algorithm 15 (Ed25519) |  |  |
| Algorithm 16 (Ed448) |  |  |
| Algorithm 18 (ML-DSA-44) |  |  |
| Algorithm 19 (MTL-ML-DSA-44) |  |  |
| Digest 1 (SHA-1) | 0x9c9fcea62bd0a723b62a2f1e98de0ee3df813619 | 0x9c9fcea62bd0a723b62a2f1e98de0ee3df813619 |
| Digest 2 (SHA-256) | 0xcfe6edbd47a032585834a6921d1d05cb70fcc36d | 0xcfe6edbd47a032585834a6921d1d05cb70fcc36d |
| Digest 4 (SHA-384) |  |  |
| Root trust anchors (DS key tags) | 19036 (KSK-2010, alg 8, digest 2); 20326 (KSK-2017, alg 8, digest 2) | 20326 (KSK-2017, alg 8, digest 2); 38696 (KSK-2024, alg 8, digest 2) |

Other algorithm numbers with a contract: none. eth_call requests: 1026.
