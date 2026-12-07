// Email Address Checker API - Cloudflare Worker (single file, no deps).
// Syntax check, MX lookup (DNS-over-HTTPS), disposable / free / role detection, typo suggestions.
// Endpoints: GET /verify?email=  GET /syntax?email=  GET /domain?domain=  POST /batch  GET /health
// No SMTP probing, no email is stored or logged.
// Disposable domain list: github.com/disposable-email-domains/disposable-email-domains (CC0 1.0).
// AI-assisted code (Claude), reviewed and tested by Pajaron OU. Apache-2.0.

const VERSION = '1.0.0';
const DISPOSABLE_LIST = `__DISPOSABLE__`;
const DISPOSABLE = new Set(DISPOSABLE_LIST.split('\n').map((s) => s.trim().toLowerCase()).filter((s) => s && !s.startsWith('#')));
const LIST_DATE = '__LISTDATE__';

const json = (obj, status = 200) => new Response(JSON.stringify(obj, null, 2), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
});

// Free / webmail providers (consumer mailboxes anyone can register).
const FREE = new Set(`gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.fr yahoo.de yahoo.es yahoo.it yahoo.co.jp yahoo.com.br yahoo.co.in ymail.com rocketmail.com
outlook.com hotmail.com hotmail.co.uk hotmail.fr hotmail.de hotmail.it hotmail.es live.com live.co.uk live.fr live.de msn.com passport.com
aol.com aim.com icloud.com me.com mac.com mail.com email.com usa.com post.com gmx.com gmx.net gmx.de gmx.at gmx.ch gmx.fr web.de t-online.de freenet.de
proton.me protonmail.com protonmail.ch pm.me tutanota.com tutanota.de tuta.io tutamail.com zoho.com zohomail.com zohomail.eu yandex.com yandex.ru ya.ru mail.ru inbox.ru list.ru bk.ru rambler.ru
qq.com 163.com 126.com yeah.net sina.com sohu.com naver.com daum.net hanmail.net
orange.fr wanadoo.fr free.fr laposte.net sfr.fr libero.it virgilio.it alice.it tiscali.it seznam.cz centrum.cz atlas.cz email.cz wp.pl o2.pl onet.pl interia.pl op.pl
abv.bg mail.bg inbox.lv inbox.lt mail.ee hot.ee online.de arcor.de btinternet.com sky.com virginmedia.com talktalk.net ntlworld.com
comcast.net verizon.net att.net sbcglobal.net bellsouth.net cox.net charter.net earthlink.net optonline.net juno.com
rediffmail.com fastmail.com fastmail.fm hushmail.com mailfence.com posteo.de posteo.net runbox.com disroot.org riseup.net
bol.com.br uol.com.br terra.com.br ig.com.br shaw.ca rogers.com sympatico.ca bigpond.com optusnet.com.au xtra.co.nz telenet.be skynet.be ziggo.nl kpnmail.nl home.nl planet.nl
hey.com duck.com skiff.com`.split(/\s+/).filter(Boolean));

// Domains used for typo suggestions (most common consumer domains).
const POPULAR = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'icloud.com', 'live.com', 'msn.com', 'mail.com', 'gmx.com', 'gmx.de', 'gmx.net',
  'web.de', 't-online.de', 'yandex.com', 'yandex.ru', 'mail.ru', 'protonmail.com', 'proton.me', 'zoho.com', 'comcast.net', 'verizon.net', 'att.net', 'sbcglobal.net',
  'googlemail.com', 'yahoo.co.uk', 'hotmail.co.uk', 'hotmail.fr', 'orange.fr', 'free.fr', 'laposte.net', 'libero.it', 'wp.pl', 'o2.pl', 'seznam.cz', 'qq.com', '163.com',
  'naver.com', 'me.com', 'mac.com', 'ymail.com', 'btinternet.com', 'wanadoo.fr', 'bigpond.com', 'shaw.ca', 'rogers.com', 'fastmail.com', 'tutanota.com', 'inbox.lv', 'mail.ee'];
const POPULAR_SET = new Set(POPULAR);
const COMMON_TLDS = ['com', 'net', 'org', 'de', 'fr', 'it', 'es', 'nl', 'pl', 'cz', 'ru', 'uk', 'co.uk', 'ca', 'au', 'ee', 'lv', 'lt', 'se', 'io', 'me', 'edu', 'gov', 'info', 'biz', 'us'];
const TLD_TYPOS = { con: 'com', cmo: 'com', ocm: 'com', vom: 'com', xom: 'com', comm: 'com', coom: 'com', cm: 'com', om: 'com', co: null, nte: 'net', ner: 'net', nett: 'net', ogr: 'org', orgg: 'org' };

// Role-based local parts (shared/team mailboxes).
const ROLE = new Set(`abuse admin administrator accounts accounting billing booking bookings careers ceo compliance contact contactus contact-us customercare customerservice
dev devnull developer developers dns enquiries enquiry feedback finance ftp hello help helpdesk hostmaster hr info information inquiries inquiry invoice invoices it jobs
legal list mail mailer-daemon marketing media news newsletter no-reply noc noreply null office operations orders owner partners postmaster press privacy purchasing
recruitment reply root sales security service services shop spam staff subscribe support sysadmin team tech test undisclosed-recipients unsubscribe uucp usenet
webmaster welcome www`.split(/\s+/).filter(Boolean));

// ------------------------------------------------------------------ syntax
const ATEXT = /^[A-Za-z0-9!#$%&'*+\/=?^_`{|}~-]+$/;
const ATEXT_U = /^[\p{L}\p{N}!#$%&'*+\/=?^_`{|}~-]+$/u; // SMTPUTF8 (RFC 6531) local parts

function toAsciiDomain(d) {
  if (/^[\x00-\x7f]*$/.test(d)) return d.toLowerCase();
  try { return new URL('http://' + d).hostname; } catch { return null; }
}

function checkSyntax(input) {
  const errors = [];
  const raw = String(input ?? '');
  let email = raw.trim();
  // Accept "Name <addr>" and mailto: forms.
  const angle = email.match(/<([^<>]+)>\s*$/);
  if (angle) email = angle[1].trim();
  email = email.replace(/^mailto:/i, '');
  const r = { input: raw, email, valid: false, local: null, domain: null, ascii_domain: null, smtputf8: false, errors };
  if (!email) { errors.push('empty'); return r; }
  if (email.length > 254) errors.push('address longer than 254 characters');
  const at = email.lastIndexOf('@');
  if (at < 1) { errors.push(at === 0 ? 'missing local part' : 'missing @'); return r; }
  const local = email.slice(0, at);
  let domain = email.slice(at + 1);
  r.local = local; r.domain = domain;
  if (!domain) { errors.push('missing domain'); return r; }
  // Local part: dot-atom or quoted-string (RFC 5322 3.4.1 / RFC 5321 4.1.2)
  if (new TextEncoder().encode(local).length > 64) errors.push('local part longer than 64 octets');
  if (local.startsWith('"') && local.endsWith('"') && local.length >= 2) {
    const q = local.slice(1, -1);
    if (!/^([\x20\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*$/.test(q)) errors.push('invalid characters in quoted local part');
  } else {
    if (local.startsWith('.') || local.endsWith('.')) errors.push('local part starts or ends with a dot');
    if (local.includes('..')) errors.push('consecutive dots in local part');
    const atoms = local.split('.').filter(Boolean);
    if (atoms.some((a) => !ATEXT.test(a))) {
      if (atoms.every((a) => ATEXT_U.test(a))) r.smtputf8 = true;
      else errors.push('invalid characters in local part');
    }
  }
  // Domain: hostname (LDH labels, IDN allowed) or address literal
  if (/^\[.*\]$/.test(domain)) {
    r.ascii_domain = domain;
    errors.push('IP address literal domains are not accepted by most mail systems');
  } else {
    if (domain.endsWith('.')) domain = domain.slice(0, -1);
    const ascii = toAsciiDomain(domain);
    if (!ascii) errors.push('invalid domain');
    else {
      r.ascii_domain = ascii;
      if (ascii.length > 253) errors.push('domain longer than 253 characters');
      const labels = ascii.split('.');
      if (labels.length < 2) errors.push('domain has no top-level domain');
      for (const l of labels) {
        if (!l) { errors.push('empty domain label'); break; }
        if (l.length > 63) { errors.push('domain label longer than 63 characters'); break; }
        if (!/^[a-z0-9-]+$/.test(l)) { errors.push('invalid characters in domain'); break; }
        if (l.startsWith('-') || l.endsWith('-')) { errors.push('domain label starts or ends with a hyphen'); break; }
      }
      const tld = labels[labels.length - 1];
      if (labels.length >= 2 && !/^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) errors.push('invalid top-level domain');
    }
  }
  r.valid = errors.length === 0;
  return r;
}

// ------------------------------------------------------------------ helpers
function isDisposable(domain) {
  if (!domain) return false;
  const parts = domain.split('.');
  for (let i = 0; i < parts.length - 1; i++) if (DISPOSABLE.has(parts.slice(i).join('.'))) return true;
  return false;
}

function dl(a, b) { // Damerau-Levenshtein (optimal string alignment)
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 2) return 9;
  const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 1; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) {
    const c = a[i - 1] === b[j - 1] ? 0 : 1;
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c);
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[m][n];
}

function suggestDomain(domain) {
  if (!domain || POPULAR_SET.has(domain) || FREE.has(domain)) return null;
  let best = null, bestD = 3;
  for (const p of POPULAR) {
    const dd = dl(domain, p);
    if (dd < bestD) { bestD = dd; best = p; }
  }
  const limit = domain.length <= 9 ? 1 : 2;
  if (best && bestD <= limit) return best;
  // TLD-only typo: example.con -> example.com
  const i = domain.lastIndexOf('.');
  const tld = domain.slice(i + 1);
  if (TLD_TYPOS[tld]) return domain.slice(0, i + 1) + TLD_TYPOS[tld];
  return null;
}

function normalizeAddress(local, domain) {
  if (!local || !domain) return null;
  let l = local.toLowerCase();
  let d = domain;
  if (d === 'googlemail.com') d = 'gmail.com';
  if (d === 'gmail.com') l = l.split('+')[0].replace(/\./g, '');
  else if (['outlook.com', 'hotmail.com', 'live.com', 'icloud.com', 'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'pm.me', 'fastmail.com', 'yandex.ru', 'yandex.com', 'zoho.com'].includes(d)) l = l.split('+')[0];
  else if (d.startsWith('yahoo.') || d === 'ymail.com') l = l.split('-')[0];
  return `${l}@${d}`;
}

// ------------------------------------------------------------------ DNS (DNS-over-HTTPS)
async function doh(name, type) {
  const urls = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
  ];
  let lastErr;
  for (const u of urls) {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 4000);
      const res = await fetch(u, { headers: { accept: 'application/dns-json' }, signal: ctrl.signal });
      clearTimeout(t);
      if (!res.ok) { lastErr = 'HTTP ' + res.status; continue; }
      const j = await res.json();
      if (j.Status === 2) { lastErr = 'SERVFAIL'; continue; }
      return j;
    } catch (e) { lastErr = String(e && e.message || e); }
  }
  return { error: lastErr || 'dns lookup failed' };
}

async function lookupDomain(domain) {
  const out = { domain, mx_found: false, mx_records: [], null_mx: false, a_fallback: false, nxdomain: false, dns_error: null };
  const mx = await doh(domain, 'MX');
  if (mx.error) { out.dns_error = mx.error; return out; }
  if (mx.Status === 3) { out.nxdomain = true; return out; }
  const recs = (mx.Answer || []).filter((a) => a.type === 15).map((a) => {
    const [pri, ...host] = String(a.data).trim().split(/\s+/);
    return { priority: Number(pri), exchange: host.join(' ').replace(/\.$/, '') };
  }).sort((a, b) => a.priority - b.priority);
  if (recs.length === 1 && (recs[0].exchange === '' || recs[0].exchange === '.')) { out.null_mx = true; return out; } // RFC 7505
  out.mx_records = recs.filter((r) => r.exchange && r.exchange !== '.');
  out.mx_found = out.mx_records.length > 0;
  if (!out.mx_found) { // RFC 5321 5.1 implicit MX: A/AAAA record of the domain
    const a = await doh(domain, 'A');
    if (!a.error && (a.Answer || []).some((x) => x.type === 1)) out.a_fallback = true;
    else {
      const aaaa = await doh(domain, 'AAAA');
      if (!aaaa.error && (aaaa.Answer || []).some((x) => x.type === 28)) out.a_fallback = true;
    }
  }
  return out;
}

function providerHint(mxRecords) {
  const h = mxRecords.map((r) => r.exchange.toLowerCase()).join(' ');
  const map = [['google.com', 'Google Workspace / Gmail'], ['googlemail.com', 'Google Workspace / Gmail'], ['outlook.com', 'Microsoft 365 / Outlook'],
    ['yahoodns.net', 'Yahoo'], ['icloud.com', 'Apple iCloud'], ['zoho', 'Zoho Mail'], ['protonmail.ch', 'Proton Mail'], ['messagingengine.com', 'Fastmail'],
    ['mimecast', 'Mimecast'], ['pphosted.com', 'Proofpoint'], ['secureserver.net', 'GoDaddy'], ['yandex', 'Yandex'], ['mail.ru', 'Mail.ru'], ['gmx', 'GMX / United Internet'],
    ['web.de', 'WEB.DE'], ['ovh.net', 'OVH'], ['amazonaws.com', 'Amazon SES/WorkMail'], ['mailgun.org', 'Mailgun'], ['sendgrid.net', 'SendGrid'], ['emailsrvr.com', 'Rackspace'],
    ['qq.com', 'Tencent QQ'], ['163.com', 'NetEase'], ['barracudanetworks.com', 'Barracuda'], ['hostinger', 'Hostinger'], ['zone.eu', 'Zone.ee']];
  for (const [k, v] of map) if (h.includes(k)) return v;
  return null;
}

// ------------------------------------------------------------------ verify
async function verify(input, opts = {}) {
  const s = checkSyntax(input);
  const domain = s.ascii_domain && !s.ascii_domain.startsWith('[') ? s.ascii_domain : null;
  const localLc = (s.local || '').toLowerCase().replace(/^"|"$/g, '');
  const res = {
    email: s.email,
    normalized: s.valid ? normalizeAddress(s.local, domain) : null,
    verdict: 'invalid',
    score: 0,
    syntax: { valid: s.valid, errors: s.errors, smtputf8: s.smtputf8 },
    local_part: s.local,
    domain: domain || s.domain,
    disposable: isDisposable(domain),
    free_provider: domain ? FREE.has(domain) : false,
    role_account: ROLE.has(localLc.split('+')[0]),
    did_you_mean: null,
    dns: null,
    mail_provider: null,
    reasons: [],
  };
  const sugg = suggestDomain(domain);
  if (sugg && s.local) res.did_you_mean = `${s.local}@${sugg}`;
  if (!s.valid) { res.reasons.push('syntax: ' + s.errors.join('; ')); return res; }
  if (opts.dns !== false && domain) {
    let p = opts.cache && opts.cache.get(domain);
    if (!p) { p = lookupDomain(domain); if (opts.cache) opts.cache.set(domain, p); }
    const d = await p;
    res.dns = { mx_found: d.mx_found, mx_records: d.mx_records.slice(0, 10), implicit_mx_a_record: d.a_fallback, null_mx: d.null_mx, nxdomain: d.nxdomain, error: d.dns_error };
    res.mail_provider = providerHint(d.mx_records);
  }
  // Scoring
  let score = 100;
  const dns = res.dns;
  let deliverableDomain = true;
  if (dns) {
    if (dns.error) { score -= 30; res.reasons.push('DNS lookup failed, domain not verified'); }
    else if (dns.nxdomain) { deliverableDomain = false; res.reasons.push('domain does not exist'); }
    else if (dns.null_mx) { deliverableDomain = false; res.reasons.push('domain declares it accepts no email (null MX)'); }
    else if (!dns.mx_found && !dns.implicit_mx_a_record) { deliverableDomain = false; res.reasons.push('domain has no MX or A record'); }
    else if (!dns.mx_found) { score -= 25; res.reasons.push('no MX record, only an A record (implicit MX)'); }
  }
  if (res.disposable) { score -= 70; res.reasons.push('disposable / temporary email domain'); }
  if (res.did_you_mean) { score -= 40; res.reasons.push('possible typo in domain'); }
  if (res.role_account) { score -= 15; res.reasons.push('role-based address (shared mailbox)'); }
  if (s.smtputf8) { score -= 10; res.reasons.push('non-ASCII local part needs SMTPUTF8 support'); }
  if (!deliverableDomain) score = 0;
  res.score = Math.max(0, Math.min(100, score));
  if (!deliverableDomain) res.verdict = 'invalid';
  else if (res.disposable) res.verdict = 'disposable';
  else if (res.score >= 80) res.verdict = dns ? 'valid' : 'valid_syntax';
  else res.verdict = 'risky';
  return res;
}

async function domainInfo(input) {
  let d = String(input || '').trim().toLowerCase().replace(/^.*@/, '').replace(/\.$/, '');
  const ascii = toAsciiDomain(d);
  const s = ascii ? checkSyntax('x@' + ascii) : { valid: false, errors: ['invalid domain'] };
  if (!s.valid) return { domain: d, valid: false, errors: s.errors };
  const dns = await lookupDomain(ascii);
  return {
    domain: ascii, valid: true, disposable: isDisposable(ascii), free_provider: FREE.has(ascii),
    did_you_mean: suggestDomain(ascii), accepts_mail: !dns.nxdomain && !dns.null_mx && !dns.dns_error && (dns.mx_found || dns.a_fallback),
    dns: { mx_found: dns.mx_found, mx_records: dns.mx_records.slice(0, 10), implicit_mx_a_record: dns.a_fallback, null_mx: dns.null_mx, nxdomain: dns.nxdomain, error: dns.dns_error },
    mail_provider: providerHint(dns.mx_records),
  };
}

const BATCH_MAX = 25;
const DOCS = {
  name: 'Email Address Checker API', version: VERSION,
  endpoints: {
    'GET /verify?email=': 'Full check: syntax, MX/DNS, disposable, free provider, role account, typo suggestion, score + verdict',
    'GET /syntax?email=': 'Syntax-only check (no DNS), fastest',
    'GET /domain?domain=': 'Domain check: MX records, disposable, free provider, accepts mail',
    'POST /batch': `{"emails": [...]} up to ${BATCH_MAX} addresses, optional "dns": false`,
    'GET /health': 'Service status and list size',
  },
  note: 'No SMTP mailbox probing: an address can pass all checks and the mailbox may still not exist.',
};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': '*' } });
    try {
      if (path === '/' ) return json(DOCS);
      if (path === '/health') return json({ status: 'ok', version: VERSION, disposable_domains: DISPOSABLE.size, disposable_list_date: LIST_DATE });
      if (path === '/batch') {
        if (request.method !== 'POST') return json({ error: 'use POST with JSON body {"emails": [...]}' }, 405);
        let body;
        try { body = await request.json(); } catch { return json({ error: 'body must be JSON: {"emails": [...]}' }, 400); }
        const list = Array.isArray(body) ? body : body && body.emails;
        if (!Array.isArray(list) || !list.length) return json({ error: 'provide a non-empty "emails" array' }, 400);
        if (list.length > BATCH_MAX) return json({ error: `max ${BATCH_MAX} emails per batch` }, 413);
        const dns = !(body && body.dns === false);
        const cache = new Map();
        const results = await Promise.all(list.map((e) => verify(e, { dns, cache })));
        const summary = {};
        for (const r of results) summary[r.verdict] = (summary[r.verdict] || 0) + 1;
        return json({ count: results.length, summary, results });
      }
      if (request.method !== 'GET') return json({ error: 'method not allowed' }, 405);
      if (path === '/verify' || path === '/syntax') {
        const email = url.searchParams.get('email');
        if (email === null || email === '') return json({ error: 'missing ?email= parameter' }, 400);
        if (email.length > 512) return json({ error: 'email parameter too long' }, 400);
        const r = await verify(email, { dns: path === '/verify' });
        if (path === '/syntax') delete r.dns, delete r.mail_provider;
        return json(r);
      }
      if (path === '/domain') {
        const d = url.searchParams.get('domain');
        if (!d) return json({ error: 'missing ?domain= parameter' }, 400);
        if (d.length > 300) return json({ error: 'domain parameter too long' }, 400);
        return json(await domainInfo(d));
      }
      return json({ error: 'not found', ...DOCS }, 404);
    } catch (e) {
      return json({ error: 'internal error' }, 500);
    }
  },
};
