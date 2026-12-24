# Notices

AuRecon © 2026 Aleocrophic (ZetaGo-Aurum), under the
[GNU GPL, version 3 or later](LICENSE), or the
[AuRecon Gold License 1.0](LICENSE-GOLD.md) if you hold a grant for it.

The licences cover the code, not the name: a changed version that you pass on must not
look like the original. “Based on AuRecon” is fine.

## Libraries

Packages and the installer bring these along, unchanged. Each keeps its own licence; the
texts lie next to the libraries in their `*.dist-info` folders.

| Library | Licence | | Library | Licence |
|---|---|---|---|---|
| anyio | MIT | | phonenumbers | Apache-2.0 |
| certifi | MPL-2.0 | | platformdirs | MIT |
| click | BSD-3-Clause | | Pygments | BSD-2-Clause |
| dnspython | ISC | | Rich | MIT |
| exceptiongroup | MIT | | socksio | MIT |
| h11 | MIT | | Starlette | BSD-3-Clause |
| httpcore, httpx | BSD-3-Clause | | Textual | MIT |
| idna | BSD-3-Clause | | tomli | MIT |
| linkify-it-py | MIT | | typing_extensions | PSF-2.0 |
| markdown-it-py, mdit-py-plugins | MIT | | Uvicorn | BSD-3-Clause |
| mdurl | MIT | | | |

The native engine contains Rust libraries, among them Tokio, rustls, ring, regex and
serde, and musl libc in the builds for Linux. All of them, with the full texts of their
licences, are in [THIRD-PARTY.txt](engine/THIRD-PARTY.txt).

The Windows package also contains the embeddable Python from python.org, under the
[PSF licence](https://docs.python.org/3/license.html) (`python/LICENSE.txt`).

## Data

| Data | Source | Licence |
|---|---|---|
| Domain suffixes (`suffixes.z`) | [Public Suffix List](https://publicsuffix.org/) | [MPL-2.0](https://mozilla.org/MPL/2.0/); the rules in a compact form, made by `scripts/update_data.py` |
| Makers of network devices (`oui.z`) | [IEEE Registration Authority](https://standards-oui.ieee.org/) | public registry |
| Throwaway mail domains (`disposable.z`) | [disposable-email-domains](https://pypi.org/project/disposable-email-domains/) | MIT, © Dustin Ingram |
| Phone numbering plans | [phonenumbers](https://pypi.org/project/phonenumbers/), from Google's [libphonenumber](https://github.com/google/libphonenumber) | Apache-2.0 |
| Big word lists, only if you fetch them | [SecLists](https://github.com/danielmiessler/SecLists) | MIT |

Everything else in `src/aurecon/data` (technology signatures, exposed-file rules,
sites for user names, ports, small word lists, the list of laws) was compiled for AuRecon and is under
AuRecon's own licences.

## Ideas

No code was taken from other tools, but AuRecon stands on what they taught the field.
[docs/RESEARCH.md](docs/RESEARCH.md) says who taught what.
