// Local tests: node test.mjs [baseUrl]  (no arg = import worker.js directly)
const base = process.argv[2];
let call;
if (base) call = (p, init) => fetch(base + p, init).then(async (r) => ({ status: r.status, body: await r.json() }));
else { const w = (await import('./worker.js')).default; call = async (p, init) => { const r = await w.fetch(new Request('https://x' + p, init)); return { status: r.status, body: await r.json() }; }; }
let fail = 0;
const ok = (c, m) => { if (!c) { fail++; console.log('FAIL', m); } else console.log('ok  ', m); };
const syn = async (e) => (await call('/syntax?email=' + encodeURIComponent(e))).body;
for (const e of ['simple@example.com', 'very.common@example.com', 'x@example.com', 'long.email-address-with-hyphens@and.subdomains.example.com', 'user.name+tag+sorting@example.com',
  'name/surname@example.com', '"john..doe"@example.org', '"very.(),:;<>[]\\".VERY.\\"very@\\\\ \\"very\\".unusual"@strange.example.com', 'user-@example.org', 'Joe Doe <joe@example.com>', 'mailto:a@b.co', 'test@münchen.de', 'pelé@example.com'])
  ok((await syn(e)).syntax.valid, 'valid syntax ' + e);
for (const e of ['Abc.example.com', 'A@b@c@example.com', 'a"b(c)d,e:f;g<h>i[j\\k]l@example.com', 'just"not"right@example.com', 'this is"not\\allowed@example.com',
  'john..doe@example.com', '.john@example.com', 'john.@example.com', 'a@localhost', 'a@-example.com', 'a@exa_mple.com', '1234567890123456789012345678901234567890123456789012345678901234+x@example.com', 'a@example..com', '@example.com', 'a@', 'a@[192.168.0.1]', 'a@example.c0m'])
  ok(!(await syn(e)).syntax.valid, 'invalid syntax ' + e);
let r = await syn('john@gmial.com'); ok(r.did_you_mean === 'john@gmail.com', 'typo gmial ' + r.did_you_mean);
r = await syn('john@hotmial.com'); ok(r.did_you_mean === 'john@hotmail.com', 'typo hotmial ' + r.did_you_mean);
r = await syn('john@yahooo.com'); ok(r.did_you_mean === 'john@yahoo.com', 'typo yahooo ' + r.did_you_mean);
r = await syn('john@company.con'); ok(r.did_you_mean === 'john@company.com', 'typo .con ' + r.did_you_mean);
r = await syn('john@mail.com'); ok(r.did_you_mean === null, 'no typo mail.com');
r = await syn('john@gmx.de'); ok(r.did_you_mean === null, 'no typo gmx.de');
r = await syn('john@example.com'); ok(r.did_you_mean === null, 'no typo example.com');
r = await syn('a@mailinator.com'); ok(r.disposable && r.verdict === 'disposable', 'disposable mailinator');
r = await syn('a@sub.mailinator.com'); ok(r.disposable, 'disposable subdomain');
r = await syn('a@10minutemail.com'); ok(r.disposable, 'disposable 10minutemail');
r = await syn('a@gmail.com'); ok(!r.disposable && r.free_provider, 'gmail free not disposable');
r = await syn('support@acme.com'); ok(r.role_account, 'role support');
r = await syn('john.smith@acme.com'); ok(!r.role_account && !r.free_provider, 'personal non-free');
r = await syn('J.O.H.N+news@googlemail.com'); ok(r.normalized === 'john@gmail.com', 'normalize gmail ' + r.normalized);
// DNS
r = (await call('/verify?email=someone%40gmail.com')).body; ok(r.verdict === 'valid' && r.dns.mx_found && r.mail_provider, 'verify gmail ' + r.verdict + ' ' + r.mail_provider);
r = (await call('/verify?email=a%40no-such-domain-zz9q7x.com')).body; ok(r.verdict === 'invalid' && r.dns.nxdomain, 'nxdomain ' + r.verdict);
r = (await call('/verify?email=a%40example.com')).body; ok(r.dns.null_mx && r.verdict === 'invalid', 'example.com null MX ' + JSON.stringify(r.dns));
r = (await call('/domain?domain=outlook.com')).body; ok(r.accepts_mail && r.free_provider && /Microsoft/.test(r.mail_provider), 'domain outlook ' + r.mail_provider);
r = (await call('/batch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ emails: ['a@gmail.com', 'b@gmail.com', 'x@mailinator.com', 'bad@@x'] }) }));
ok(r.status === 200 && r.body.count === 4 && r.body.summary.valid === 2 && r.body.summary.disposable === 1 && r.body.summary.invalid === 1, 'batch ' + JSON.stringify(r.body.summary));
ok((await call('/batch', { method: 'POST', body: JSON.stringify({ emails: Array(21).fill('a@b.com') }) })).status === 413, 'batch 413');
ok((await call('/batch')).status === 405, 'batch GET 405');
ok((await call('/verify')).status === 400, 'missing param 400');
ok((await call('/nope')).status === 404, '404');
r = (await call('/health')).body; ok(r.status === 'ok' && r.disposable_domains > 5000, 'health ' + r.disposable_domains);
console.log(fail ? `${fail} FAILED` : 'ALL PASS'); process.exit(fail ? 1 : 0);
