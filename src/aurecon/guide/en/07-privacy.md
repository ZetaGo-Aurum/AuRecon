# Permission and privacy

## What you may scan

Your own systems, and those whose owner allowed it, best in writing: what, when, and how
hard. Scanning without permission is a crime in many countries. A public bug bounty
programme is a permission too, within its rules.

Which law, and which article? AuRecon brings a list of 139 laws and treaties from 102
countries on every continent, each with a link to its text:

```
aurecon laws                 # yours, going by the region in the settings
aurecon laws japan           # a country, or a continent such as europe
aurecon laws world           # treaties and rules between countries
aurecon laws research        # who protects those who report weaknesses in good faith
```

The list is no legal advice. Laws change; ask a lawyer when it matters.

AuRecon helps you to stay inside the line:

- `passive` and `quick` do nothing an ordinary visitor or a DNS query would not do.
- Everything beyond asks first and writes your answer with the date to
  `permissions.jsonl`, next to the history.
- It names itself in every request (`AuRecon/1.0.0`), follows robots.txt while crawling
  and slows down when a site is struggling.
- It looks and reports. It does not break in: no password guessing, no exploits, no
  disturbing of WiFi, no getting around protection.

When you find something in a system of somebody else, tell the owner, and only the owner.
Many sites name the right address in `/.well-known/security.txt`; AuRecon shows it.

## What leaves your machine

Your targets have to be looked up somewhere. These services learn what you ask for:

| You scan | Asked services learn |
|---|---|
| a site | its name: certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | its addresses: Shodan InternetDB, ipwho.is, rdap.org, Team Cymru (DNS) |
| | names and versions of script libraries, without the site: osv.dev |
| a network or an AS number | it: rdap.org, RIPEstat, PeeringDB |
| an email address | the address: Gravatar and Have I Been Pwned or XposedOrNot (as a request about it), keys.openpgp.org |
| a username | the name: the 90 sites that are checked |
| a phone number | nothing, unless you set a Numverify key |
| a file, WiFi, your network | nothing |
| anything, where your network blocks or bends DNS | the names: Cloudflare, or else Google or Quad9 (DNS over HTTPS, see `network.doh`) |

Services for which you set a key are asked as well. `--skip` leaves out modules you do not
want, for example `--skip subs,history,intel`. AuRecon itself collects nothing: no
statistics, no accounts, no update checks.

## What stays on your machine

Scans, settings and permissions, readable only by you. `aurecon config path` and
`aurecon scans` show them, `aurecon scans --delete ID` removes a scan. Found passwords and
keys are masked in results, unless you switch that off with
`aurecon config set mask_secrets false`.

Personal data in a report, such as names and addresses, is still personal data. Keep what
you need, share it only with those who need it, and delete the rest.
