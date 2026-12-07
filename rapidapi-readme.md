# Email Address Checker - quick start

Check an address with one GET request:

```
GET /verify?email=john.doe@gmial.com
```

Response (shortened):

```json
{
"email": "john.doe@gmial.com",
"normalized": "john.doe@gmial.com",
"verdict": "risky",
"score": 60,
"syntax": { "valid": true, "errors": [], "smtputf8": false },
"disposable": false,
"free_provider": false,
"role_account": false,
"did_you_mean": "john.doe@gmail.com",
"dns": { "mx_found": true, "mx_records": [], "null_mx": false, "nxdomain": false },
"mail_provider": null,
"reasons": ["possible typo in domain"]
}
```

## Verdicts

- **valid** - syntax OK, domain accepts mail, not disposable, no typo, score 80+
- **risky** - deliverable domain but something is off (typo suggestion, role account, only an A record, DNS lookup failed)
- **disposable** - temporary / throwaway email domain
- **invalid** - bad syntax, domain does not exist, null MX or no mail records
- **valid_syntax** - only from /syntax (no DNS check)

## Endpoints

- `GET /verify?email=` - full check (syntax + DNS + all flags)
- `GET /syntax?email=` - same without DNS, fastest
- `GET /domain?domain=` - domain only: MX records, accepts_mail, disposable, free provider, mail provider hint
- `POST /batch` - body `{"emails": ["a@x.com", "b@y.com"], "dns": true}`, up to 20 addresses, returns results + verdict summary

## Sign-up form example (JavaScript)

```js
const r = await fetch('https://email-address-checker.p.rapidapi.com/verify?email=' + encodeURIComponent(email), {
headers: { 'x-rapidapi-key': KEY, 'x-rapidapi-host': 'email-address-checker.p.rapidapi.com' }
}).then(res => res.json());
if (r.verdict === 'invalid' || r.verdict === 'disposable') showError('Please use a real email address');
else if (r.did_you_mean) showHint('Did you mean ' + r.did_you_mean + '?');
```

## Limits (honest)

No SMTP mailbox probing: an address can pass every check and the mailbox may still not exist. Typo suggestions are hints. Disposable list: open CC0 list with 10,000+ domains. Nothing is stored.

Source code: https://github.com/agebreakco-prog/email-checker-api - built with AI assistance (Claude), reviewed and tested by the author.
