// census/2-signing-algs.mjs: which DNSSEC algorithms each zone actually signs with.
//
// Zones: every zone in zones.jsonl, plus every ancestor of an imported name (e.g. co.uk above x.co.uk).
// Per name: DNSKEY and SOA with +dnssec, through a local validating unbound. A zone "signs with" algorithm A when an
// RRSIG over its DNSKEY RRset or its apex SOA has algorithm A and a key tag that matches a published DNSKEY of
// algorithm A (key tags per RFC 4034 Appendix B). Published keys that sign nothing do not count. A name is a zone
// apex when the SOA answer is owned by the name itself. Zones that answer SERVFAIL are asked again with checking
// disabled (+cd), to tell "signed but not validating" from "no answer"; that result is in the row's `cd` field.
//
// Pitfalls handled here (see README): names are passed fully qualified, because dig reads bare `in`, `ch`, `mx`,
// `md`, `mg`, `mr` as a class or type keyword; concurrency is low (6) and SERVFAIL/TIMEOUT answers are retried once,
// because a loaded local resolver returns SERVFAIL for good zones.
//
// Needs: Node >= 22, unbound, dig, and the root trust anchor at /usr/share/dns/root.key (Debian/Ubuntu package
// dns-root-data) or at $ROOT_KEY.
// Usage: node census/2-signing-algs.mjs <zones.jsonl> <out dir>     (writes signing-algs.jsonl, signing-algs-meta.json)

import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const [ZONES, OUT0] = process.argv.slice(2);
if (!ZONES || !OUT0) { console.error('usage: 2-signing-algs.mjs <zones.jsonl> <out dir>'); process.exit(2); }
const OUT = path.resolve(OUT0);
fs.mkdirSync(OUT, { recursive: true });
const PORT = 5337;

const all = fs.readFileSync(ZONES, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const names = new Map(all.map((z) => [z.zone.toLowerCase(), { sources: z.sources }]));
for (const z of all) if (z.sources.includes('imported')) {
  const labels = z.zone.toLowerCase().split('.');
  for (let i = 1; i < labels.length; i++) { const a = labels.slice(i).join('.'); if (!names.has(a)) names.set(a, { sources: ['ancestor of an imported name'] }); }
}

fs.copyFileSync(process.env.ROOT_KEY || '/usr/share/dns/root.key', path.join(OUT, 'root.key'));
const conf = path.join(OUT, 'unbound.conf');
fs.writeFileSync(conf, `server:\n  interface: 127.0.0.1\n  port: ${PORT}\n  do-daemonize: no\n  use-syslog: no\n  username: ""\n  chroot: ""\n  directory: "${OUT}"\n  pidfile: ""\n  auto-trust-anchor-file: "${path.join(OUT, 'root.key')}"\n  val-log-level: 0\n  num-threads: 2\n  msg-cache-size: 64m\n  rrset-cache-size: 128m\n  harden-algo-downgrade: no\n`);
const ub = spawn('unbound', ['-c', conf], { stdio: 'ignore' });
await new Promise((ok) => setTimeout(ok, 1500));
const meta = { resolver: execFileSync('unbound', ['-V'], { encoding: 'utf8' }).split('\n')[0], dig: spawnSync('dig', ['-v'], { encoding: 'utf8' }).stderr.trim(), start: new Date().toISOString(), names: names.size };

const archive = [];
function dig1(name, type, cd) {
  return new Promise((ok) => execFile('dig', ['@127.0.0.1', '-p', String(PORT), '+dnssec', ...(cd ? ['+cd'] : []), '+time=8', '+tries=3', '+nocmd', '+nostats', '+noquestion', name.endsWith('.') ? name : name + '.', type],
    { encoding: 'utf8', maxBuffer: 16 << 20 }, (e, so) => {
      const out = so || ''; archive.push(`;; ${new Date().toISOString()} ${name} ${type}${cd ? ' +cd' : ''}\n${out}`);
      const status = (out.match(/status: (\w+)/) || [])[1] ?? 'TIMEOUT';
      const ans = []; let inAns = false;
      for (const l of out.split('\n')) {
        if (l.startsWith(';; ANSWER SECTION')) { inAns = true; continue; }
        if (l.startsWith(';;')) { inAns = false; continue; }
        if (inAns && l.trim()) ans.push(l.trim().split(/\s+/));
      }
      ok({ status, ad: /flags:[^;]*\bad\b/.test(out), ans });
    }));
}
async function dig(name, type, cd = false) { const r = await dig1(name, type, cd); if (r.status !== 'SERVFAIL' && r.status !== 'TIMEOUT') return r; await new Promise((ok) => setTimeout(ok, 2000)); return dig1(name, type, cd); }
function keytag(rd) { let ac = 0; for (let i = 0; i < rd.length; i++) ac += i & 1 ? rd[i] : rd[i] << 8; ac += (ac >> 16) & 0xffff; return ac & 0xffff; }

async function check(name, cd = false) {
  const [k, soa] = await Promise.all([dig(name, 'DNSKEY', cd), dig(name, 'SOA', cd)]);
  const owner = (f) => f[0].toLowerCase().replace(/\.$/, '');
  const keys = k.ans.filter((f) => f[3] === 'DNSKEY' && owner(f) === name).map((f) => {
    const flags = +f[4], alg = +f[6]; const key = Buffer.from(f.slice(7).join(''), 'base64');
    return { tag: keytag(Buffer.concat([Buffer.from([flags >> 8, flags & 255, +f[5], alg]), key])), alg, flags };
  });
  const apex = soa.ans.some((f) => f[3] === 'SOA' && owner(f) === name);
  const sigs = [...k.ans.filter((f) => f[3] === 'RRSIG' && f[4] === 'DNSKEY' && owner(f) === name).map((f) => ({ rrset: 'DNSKEY', alg: +f[5], tag: +f[10] })),
    ...soa.ans.filter((f) => f[3] === 'RRSIG' && f[4] === 'SOA' && owner(f) === name).map((f) => ({ rrset: 'SOA', alg: +f[5], tag: +f[10] }))];
  const matched = sigs.filter((s) => keys.some((x) => x.tag === s.tag && x.alg === s.alg));
  return {
    name, sources: names.get(name).sources, dnskey_status: k.status, soa_status: soa.status, apex, ad: k.ad || soa.ad,
    published_algs: [...new Set(keys.map((x) => x.alg))].sort((a, b) => a - b),
    signing_algs: [...new Set(matched.map((s) => s.alg))].sort((a, b) => a - b),
    signers: matched.map((s) => `${s.rrset}:${s.tag}/alg${s.alg}`),
    unmatched_rrsig_tags: sigs.filter((s) => !matched.includes(s)).map((s) => `${s.rrset}:${s.tag}/alg${s.alg}`),
  };
}
async function pool(items, n, fn) { const out = []; let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const j = i++; out[j] = await fn(items[j]); } })); return out; }
const R = await pool([...names.keys()].sort(), +(process.env.CONC || 6), (n) => check(n));
// Checking-disabled retry for SERVFAIL zones.
const sf = R.filter((r) => r.dnskey_status === 'SERVFAIL');
const CDR = await pool(sf.map((r) => r.name), +(process.env.CONC || 6), (n) => check(n, true));
sf.forEach((r, i) => { const c = CDR[i]; r.cd = { dnskey_status: c.dnskey_status, signing_algs: c.signing_algs, published_algs: c.published_algs }; });
meta.cd_retried = sf.length;
ub.kill(); meta.end = new Date().toISOString();
fs.writeFileSync(path.join(OUT, 'signing-algs-answers.txt'), archive.join('\n'));
meta.raw_archive_sha256 = crypto.createHash('sha256').update(fs.readFileSync(path.join(OUT, 'signing-algs-answers.txt'))).digest('hex');
fs.writeFileSync(path.join(OUT, 'signing-algs.jsonl'), R.map((r) => JSON.stringify(r)).join('\n') + '\n');
fs.writeFileSync(path.join(OUT, 'signing-algs-meta.json'), JSON.stringify(meta, null, 1) + '\n');
console.log(JSON.stringify(meta));
