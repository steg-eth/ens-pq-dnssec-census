// census/3-signing-keys.mjs: which DNSKEYs actually sign, their RSA sizes, and the parent DS records.
//
// For every zone in zones.jsonl:
//   - DNSKEY RRset: key tags in the RRSIGs over it;
//   - other RRsets: key tags in the RRSIGs over SOA, NS, TXT at the apex and TXT at _ens.<zone> (the RRsets the ENS
//     registrar and resolvers prove), where they exist;
//   - parent DS: which DNSKEY each DS references (key tag + algorithm, and the digest recomputed over owner name +
//     DNSKEY RDATA for digest types 1, 2, 4), and the DS digest types.
// RSA modulus bits come from the DNSKEY RDATA (RFC 3110). A zone's class is the smallest RSA modulus among the keys
// that sign any of the RRsets above.
//
// Same pitfall handling as 2-signing-algs.mjs: fully qualified names, low concurrency (3), one retry on
// SERVFAIL/TIMEOUT. Needs: Node >= 22, unbound, dig, root trust anchor (as in 2-signing-algs.mjs).
// Usage: node census/3-signing-keys.mjs <zones.jsonl> <out dir>     (writes signing-keys.jsonl, signing-keys-meta.json)

import { execFile, execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const [ZONES, OUT0] = process.argv.slice(2);
if (!ZONES || !OUT0) { console.error('usage: 3-signing-keys.mjs <zones.jsonl> <out dir>'); process.exit(2); }
const OUT = path.resolve(OUT0);
fs.mkdirSync(OUT, { recursive: true });
const PORT = 5336;

// ---- inputs ----------------------------------------------------------------------------
const all = fs.readFileSync(ZONES, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const sourcesOf = new Map(all.map((z) => [z.zone.toLowerCase(), z.sources]));
const targetZones = new Set(sourcesOf.keys());

// ---- resolver --------------------------------------------------------------------------
const conf = path.join(OUT, 'unbound.conf');
fs.copyFileSync(process.env.ROOT_KEY || '/usr/share/dns/root.key', path.join(OUT, 'root.key'));
fs.writeFileSync(conf, `server:\n  interface: 127.0.0.1\n  port: ${PORT}\n  do-daemonize: no\n  use-syslog: no\n  username: ""\n  chroot: ""\n  directory: "${OUT}"\n  pidfile: ""\n  auto-trust-anchor-file: "${path.join(OUT, 'root.key')}"\n  val-log-level: 0\n  num-threads: 2\n  msg-cache-size: 64m\n  rrset-cache-size: 128m\n  harden-algo-downgrade: no\n`);
const ub = spawn('unbound', ['-c', conf], { stdio: 'ignore' });
await new Promise((ok) => setTimeout(ok, 1500));
const meta = { resolver: execFileSync('unbound', ['-V'], { encoding: 'utf8' }).split('\n')[0], dig: (await import('node:child_process')).spawnSync('dig', ['-v'], { encoding: 'utf8' }).stderr.trim(), start: new Date().toISOString() };

const archive = [];
// One sequential retry for SERVFAIL/TIMEOUT answers (a loaded local resolver returns SERVFAIL for good zones).
async function dig(name, type) {
  const r = await dig1(name, type);
  if (r.status !== 'SERVFAIL' && r.status !== 'TIMEOUT') return r;
  await new Promise((ok) => setTimeout(ok, 2000));
  return dig1(name, type);
}
function dig1(name, type) {
  return new Promise((ok) => execFile('dig', ['@127.0.0.1', '-p', String(PORT), '+dnssec', '+time=8', '+tries=3', '+nocmd', '+nostats', '+noquestion', name.endsWith('.') ? name : name + '.', type],
    { encoding: 'utf8', maxBuffer: 16 << 20 }, (e, so) => {
      const out = so || '';
      archive.push(`;; ${new Date().toISOString()} ${name} ${type}\n${out}`);
      const status = (out.match(/status: (\w+)/) || [])[1] ?? 'TIMEOUT';
      const ad = /flags:[^;]*\bad\b/.test(out);
      const rrs = out.split('\n').filter((l) => l && !l.startsWith(';')).map((l) => l.trim().split(/\s+/)).filter((f) => f.length >= 5 && f[2] === 'IN');
      ok({ status, ad, rrs });
    }));
}

// ---- DNSSEC helpers ----------------------------------------------------------------------
const wire = (name) => Buffer.concat([...name.toLowerCase().split('.').filter(Boolean).map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'latin1')])), Buffer.from([0])]);
function dnskeyRdata(f) { // f: [name ttl IN DNSKEY flags proto alg b64...]
  const flags = +f[4], proto = +f[5], alg = +f[6];
  const key = Buffer.from(f.slice(7).join(''), 'base64');
  const rd = Buffer.concat([Buffer.from([flags >> 8, flags & 255, proto, alg]), key]);
  return { flags, alg, key, rd };
}
function keytag(rd) { let ac = 0; for (let i = 0; i < rd.length; i++) ac += i & 1 ? rd[i] : rd[i] << 8; ac += (ac >> 16) & 0xffff; return ac & 0xffff; }
function rsaBits(alg, key) {
  if (![1, 5, 7, 8, 10].includes(alg)) return null;
  let i = 0, elen = key[0]; i = 1; if (elen === 0) { elen = key.readUInt16BE(1); i = 3; }
  let m = key.subarray(i + elen); let j = 0; while (j < m.length && m[j] === 0) j++; m = m.subarray(j);
  return m.length ? (m.length - 1) * 8 + (32 - Math.clz32(m[0])) : 0;
}
const HASH = { 1: 'sha1', 2: 'sha256', 4: 'sha384' };
const rrsigs = (rrs, covered) => rrs.filter((f) => f[3] === 'RRSIG' && f[4] === covered).map((f) => ({ alg: +f[5], tag: +f[10], signer: f[11].toLowerCase() }));

// ---- A: signing keys ----------------------------------------------------------------------
async function signing(zone) {
  const [k, ds, soa, ns, txt, ens] = await Promise.all([dig(zone, 'DNSKEY'), dig(zone, 'DS'), dig(zone, 'SOA'), dig(zone, 'NS'), dig(zone, 'TXT'), dig('_ens.' + zone, 'TXT')]);
  const keys = k.rrs.filter((f) => f[3] === 'DNSKEY').map((f) => { const d = dnskeyRdata(f); return { tag: keytag(d.rd), flags: d.flags, alg: d.alg, bits: rsaBits(d.alg, d.key), rd: d.rd }; });
  const byTag = (tag, alg) => keys.filter((x) => x.tag === tag && x.alg === alg);
  const dnskeySigners = rrsigs(k.rrs, 'DNSKEY');
  const other = [];
  for (const [label, r, type] of [['SOA', soa, 'SOA'], ['NS', ns, 'NS'], ['TXT', txt, 'TXT'], ['_ens TXT', ens, 'TXT']]) {
    for (const s of rrsigs(r.rrs, type)) if (s.signer === zone.toLowerCase() + '.' || s.signer === zone.toLowerCase()) other.push({ ...s, rrset: label });
  }
  const dsRecs = ds.rrs.filter((f) => f[3] === 'DS').map((f) => {
    const tag = +f[4], alg = +f[5], type = +f[6], digest = f.slice(7).join('').toLowerCase();
    const cands = byTag(tag, alg);
    const ok = HASH[type] ? cands.find((c) => crypto.createHash(HASH[type]).update(Buffer.concat([wire(zone), c.rd])).digest('hex') === digest) : undefined;
    return { tag, alg, type, matched: !!ok, bits: ok ? ok.bits : null };
  });
  const sigTags = [...dnskeySigners, ...other];
  const resolved = sigTags.map((s) => ({ ...s, key: byTag(s.tag, s.alg)[0] }));
  const signingKeys = [...new Map(resolved.filter((s) => s.key).map((s) => [s.tag + '/' + s.alg, s.key])).values()];
  const rsaSign = signingKeys.map((x) => x.bits).filter((b) => b != null);
  const dsRsa = dsRecs.filter((d) => d.matched && d.bits != null).map((d) => d.bits);
  const minSign = rsaSign.length ? Math.min(...rsaSign) : null;
  return {
    zone, sources: sourcesOf.get(zone), dnskey_status: k.status, ds_status: ds.status, ad: k.ad,
    keys: keys.map(({ tag, flags, alg, bits }) => ({ tag, flags, alg, bits })),
    dnskey_rrset_signers: dnskeySigners.map((s) => ({ tag: s.tag, alg: s.alg, bits: byTag(s.tag, s.alg)[0]?.bits ?? null, found: !!byTag(s.tag, s.alg)[0] })),
    other_rrset_signers: [...new Map(other.map((s) => [s.tag + '/' + s.alg, { tag: s.tag, alg: s.alg, bits: byTag(s.tag, s.alg)[0]?.bits ?? null, found: !!byTag(s.tag, s.alg)[0], rrsets: other.filter((o) => o.tag === s.tag && o.alg === s.alg).map((o) => o.rrset) }])).values()],
    ds: dsRecs, signing_algs: [...new Set(signingKeys.map((x) => x.alg))].sort((a, b) => a - b),
    signing_min_rsa_bits: minSign, ds_key_min_rsa_bits: dsRsa.length ? Math.min(...dsRsa) : null,
    published_min_rsa_bits: (() => { const b = keys.map((x) => x.bits).filter((x) => x != null); return b.length ? Math.min(...b) : null; })(),
    unresolved_signer_tags: resolved.filter((s) => !s.key).map((s) => s.tag),
    class: !sigTags.length ? 'no RRSIGs' : minSign == null ? 'no RSA signing key' : minSign < 1024 ? '<1024' : minSign < 2048 ? '<2048' : '>=2048',
  };
}

async function pool(items, n, fn) { const out = []; let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const j = i++; out[j] = await fn(items[j]); } })); return out; }

const A = await pool([...targetZones].sort(), +(process.env.CONC_A || 3), signing);
ub.kill();
meta.end = new Date().toISOString();

const rawFile = path.join(OUT, 'signing-keys-answers.txt');
fs.writeFileSync(rawFile, archive.join('\n'));
meta.raw_archive_sha256 = crypto.createHash('sha256').update(fs.readFileSync(rawFile)).digest('hex');
for (const r of A) { const t = [...new Set(r.ds.map((d) => d.type))].sort((a, b) => a - b); r.ds_digest_types = t; r.sha1_ds_only = t.length > 0 && t.every((x) => x === 1); }
fs.writeFileSync(path.join(OUT, 'signing-keys.jsonl'), A.map((r) => JSON.stringify(r)).join('\n') + '\n');
fs.writeFileSync(path.join(OUT, 'signing-keys-meta.json'), JSON.stringify(meta, null, 1) + '\n');
console.log(JSON.stringify({ zones: A.length, ...meta }));
