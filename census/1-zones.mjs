// census/1-zones.mjs: build the zone list (onchain reads at a pinned block, plus one root-zone AXFR).
//
// Zones:
//   imported:            every name in a Claim event of the two ENS DNS registrars (2021 0x5877…, current 0xb32c…),
//                        up to the pinned block
//   suffix-list-current: the current registrar's public suffix list 0x823b…a3ed (SuffixAdded events; the list
//                        has no removal), each confirmed with isPublicSuffix(bytes) at the pinned block
//   root-tld:            every TLD delegated in the root zone (AXFR from lax.xfr.dns.icann.org)
//
// Needs: Node >= 22, dig, and ETH_RPC_URL = an Ethereum mainnet RPC that serves eth_getLogs from block 0 and
// eth_call at the pinned block (an archive node).
// Usage: node census/1-zones.mjs <out dir>          (writes zones.jsonl, claims.jsonl, zones-meta.json)

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const OUT = process.argv[2];
const RPC = process.env.ETH_RPC_URL;
if (!OUT || !RPC) { console.error('usage: ETH_RPC_URL=… node census/1-zones.mjs <out dir>'); process.exit(2); }
fs.mkdirSync(OUT, { recursive: true });
const BLOCK = Number(process.env.BLOCK || 26550814); // the census cutoff (2026-12-03 16:29:11 UTC)
const h = (n) => '0x' + n.toString(16);
let requests = 0;
async function rpc(method, params) {
  requests++;
  const r = await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const j = await r.json(); if (j.error) throw new Error(method + ' ' + JSON.stringify(j.error)); return j.result;
}
const wire = (name) => Buffer.concat([...name.split('.').filter(Boolean).map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'latin1')])), Buffer.from([0])]);
function fromWire(b) { const l = []; let i = 0; while (i < b.length && b[i] !== 0) { l.push(b.subarray(i + 1, i + 1 + b[i]).toString('latin1')); i += 1 + b[i]; } return l.join('.').toLowerCase(); }
function abiBytes(data) { // first dynamic `bytes` argument of ABI-encoded log data
  const d = Buffer.from(data.slice(2), 'hex');
  const off = Number(BigInt('0x' + d.subarray(0, 32).toString('hex')));
  const len = Number(BigInt('0x' + d.subarray(off, off + 32).toString('hex')));
  return d.subarray(off + 32, off + 32 + len);
}

// ---- imported names: Claim events ---------------------------------------------------------
const REGISTRARS = { '2021': '0x58774bb8acd458a640af0b88238369a167546ef2', current: '0xb32cb5677a7c971689228ec835800432b339ba2b' };
const CLAIM4 = '0x87db02a0e483e2818060eddcbb3488ce44e35aff49a70d92c2aa6c8046cf01e2'; // Claim(bytes32,address,bytes,uint32)
const CLAIM3 = '0xa2e66ce20e6fb2c4f61339c364ad79f15160cf5307230c8bc4d628adbca2ba39'; // Claim(bytes32,address,bytes)
const claims = [];
for (const [registrar, address] of Object.entries(REGISTRARS)) for (const topic of [CLAIM4, CLAIM3]) {
  const logs = await rpc('eth_getLogs', [{ fromBlock: '0x0', toBlock: h(BLOCK), address, topics: [topic] }]);
  for (const l of logs) claims.push({ name: fromWire(abiBytes(l.data)), registrar, block: Number(l.blockNumber), tx: l.transactionHash, log_index: Number(l.logIndex) });
}
claims.sort((a, b) => a.block - b.block || a.log_index - b.log_index);
const imported = [...new Set(claims.map((c) => c.name).filter(Boolean))];

// ---- current suffix list ------------------------------------------------------------------
const SPL = '0x823bda9ca8c47d072376ecd595530c8fb2faa3ed';
const SUFFIX_ADDED = '0x7cad7c0907646b87ae240d676052692501082856f06ba8e2589e239a77453b09'; // SuffixAdded(bytes)
const IS_PUBLIC_SUFFIX = '0x4f89059e'; // isPublicSuffix(bytes)
const added = [...new Set((await rpc('eth_getLogs', [{ fromBlock: '0x0', toBlock: h(BLOCK), address: SPL, topics: [SUFFIX_ADDED] }])).map((l) => fromWire(abiBytes(l.data))))];
const confirmed = [];
for (const s of added) {
  const w = wire(s).toString('hex'); const len = w.length / 2;
  const data = IS_PUBLIC_SUFFIX + (32).toString(16).padStart(64, '0') + len.toString(16).padStart(64, '0') + w.padEnd(Math.ceil(len / 32) * 64, '0');
  if (BigInt(await rpc('eth_call', [{ to: SPL, data }, h(BLOCK)])) === 1n) confirmed.push(s);
}

// ---- root zone TLDs -----------------------------------------------------------------------
const axfr = execFileSync('dig', ['+nocmd', '+nostats', '+time=10', 'AXFR', '.', '@lax.xfr.dns.icann.org'], { encoding: 'utf8', maxBuffer: 512 << 20 });
const soa = axfr.split('\n').find((l) => /^\.\s+\d+\s+IN\s+SOA\s/.test(l));
const tlds = [...new Set(axfr.split('\n').map((l) => l.trim().split(/\s+/)).filter((f) => f[3] === 'NS' && /^[^.]+\.$/.test(f[0])).map((f) => f[0].slice(0, -1).toLowerCase()))].sort();

// ---- write --------------------------------------------------------------------------------
const zones = new Map();
const add = (z, src) => (zones.get(z) ?? zones.set(z, { zone: z, sources: [] }).get(z)).sources.push(src);
for (const z of imported) add(z, 'imported');
for (const z of confirmed) add(z, 'suffix-list-current');
for (const z of tlds) add(z, 'root-tld');
const sorted = [...zones.values()].sort((a, b) => a.zone.localeCompare(b.zone));
fs.writeFileSync(path.join(OUT, 'zones.jsonl'), sorted.map((z) => JSON.stringify(z)).join('\n') + '\n');
fs.writeFileSync(path.join(OUT, 'claims.jsonl'), claims.map((c) => JSON.stringify(c)).join('\n') + '\n');
const meta = { block: BLOCK, claims: claims.length, imported: imported.length, suffix_list_added: added.length, suffix_list_confirmed: confirmed.length,
  root_tlds: tlds.length, root_soa_serial: soa ? soa.trim().split(/\s+/)[6] : null, root_axfr_sha256: crypto.createHash('sha256').update(axfr).digest('hex'),
  zones: sorted.length, rpc_requests: requests, at: new Date().toISOString() };
fs.writeFileSync(path.join(OUT, 'zones-meta.json'), JSON.stringify(meta, null, 1) + '\n');
console.log(JSON.stringify(meta));
