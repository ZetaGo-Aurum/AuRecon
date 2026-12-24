# What AuRecon learned from others

Before AuRecon was written, 89 public projects were surveyed: what they do, in which language,
under which licence, and whether they are still cared for. The documentation of the most
instructive ones was read more closely. This page says what came out of it. The full list is at
the end.

No code was copied. Ideas are free, code is not: many of these projects are under the GPL or
AGPL, and AuRecon also has a second licence of its own. For the same reason its signatures,
username rules and small word lists were compiled anew. What AuRecon does ship from others is
listed in [NOTICE.md](../NOTICE.md).

## Ideas worth having

| Idea | Seen in | In AuRecon |
|---|---|---|
| Parts that feed each other: a new name leads to a new site, that to new scripts, those to new addresses | bbot, SpiderFoot, Amass | A module starts as soon as there is something for it, and keeps going while others still find things |
| Ready-made depths instead of fifty options | bbot, reconFTW | Four karats, from “the target sees nothing” to “everything” |
| Resolve names in bulk, test for wildcards more than once, then ask trusted servers again | massdns, puredns | The Rust engine does the same three steps |
| Send packets without keeping state, so that one machine can ask thousands of ports | masscan, ZMap, naabu, RustScan | The C part sends raw SYN packets; without the rights for that, ordinary connections do |
| Learn first what “not found” looks like on this site | feroxbuster, ffuf, dirsearch | Every site is asked for things that cannot exist; an exposed file counts only when its content proves it |
| Go into the folders that were found | feroxbuster, gobuster | At 24K |
| Old addresses are a map of what was forgotten | gau, waybackurls, waymore | Web archives and their addresses, checked for what still answers |
| Scripts know more than pages | LinkFinder, SecretFinder, katana | Endpoints, chunks, source maps and old libraries out of JavaScript |
| Recognise keys by their form | gitleaks, TruffleHog | Yes, but AuRecon masks them and never tries them out |
| Leave “log out” alone | bbot | Links that log out, delete or cancel are never followed |
| Say how sure a hit is | Maigret | Each finding carries its evidence and how certain it is |
| Check the checks | Maigret, WhatsMyName | A username rule must recognise a real account and refuse a random one, or it is out; `scripts/check_sites.py` tests all of them |
| Be honest about phone numbers | PhoneInfoga | A number tells country, operator and type, not a person or a place |
| A screen that people like to look at | Textual, ratatui, trippy, sniffnet | A terminal interface with mouse, themes and a phone layout |

## Where AuRecon goes its own way

- **One program.** Frameworks such as reconFTW or reNgine drive dozens of separate tools, which
  first have to be installed and kept in step. AuRecon is one package; without its engine a
  stand-in in Python takes over.
- **Permission first.** It asks before anything active, keeps a dated record of the answer, and
  names the law that applies.
- **It explains.** Every kind of finding says what was seen, why it matters and how to mend it, in
  twelve languages.
- **It stops at looking.** Left out on purpose, although some of the surveyed tools can do it:
  running exploits, guessing passwords, trying out found keys, claiming abandoned names, slipping
  past firewalls, breaking into WiFi, asking login or “forgot password” forms whether somebody has
  an account, collecting leaked data, and “tracking” phones. The last one does not work anyway:
  tools that promise a live position from a number alone show the area the number was issued for.

## Things that were good to know

- A list of sites ages fast. WhatsMyName, the reference for many username tools, was archived in
  November 2026. AuRecon therefore keeps fewer sites, 90, and a test for each.
- Android tells its WiFi scan only to apps with location rights, so in Termux the way leads
  through Termux:API; macOS hides network names from programs without them.
- Networks bend DNS more often than one thinks. AuRecon checks first whether the answers can be
  trusted, and otherwise asks over HTTPS.
- Package repositories can live on plain web space. That is what makes `apt install aurecon` and
  `pkg install aurecon` possible without a server.

## The survey

As of 23 December 2026, by area. Stars and licences as GitHub shows them.

**Whole reconnaissance**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [six2dez/reconftw](https://github.com/six2dez/reconftw) | MIT | Shell | 8,489 |
| [yogeshojha/rengine](https://github.com/yogeshojha/rengine) | GPL-3.0 | Python | 9,023 |
| [blacklanternsecurity/bbot](https://github.com/blacklanternsecurity/bbot) | AGPL-3.0 | Python | 11,685 |
| [smicallef/spiderfoot](https://github.com/smicallef/spiderfoot) | MIT | Python | 25,737 |
| [lanmaster53/recon-ng](https://github.com/lanmaster53/recon-ng) | GPL-3.0 | Python | 6,131 |
| [laramies/theHarvester](https://github.com/laramies/theHarvester) | GPL-2.0 | Python | 18,729 |
| [thewhiteh4t/FinalRecon](https://github.com/thewhiteh4t/FinalRecon) | MIT | Python | 3,075 |
| [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) | MIT | Go | 33,983 |
| [sullo/nikto](https://github.com/sullo/nikto) | see project | Perl | 10,935 |

**Subdomains and DNS**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [owasp-amass/amass](https://github.com/owasp-amass/amass) | Apache-2.0 | Go | 15,672 |
| [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) | MIT | Go | 15,056 |
| [Findomain/Findomain](https://github.com/Findomain/Findomain) | GPL-3.0 | Rust | 3,859 |
| [aboul3la/Sublist3r](https://github.com/aboul3la/Sublist3r) | GPL-2.0 | Python | 11,104 |
| [blechschmidt/massdns](https://github.com/blechschmidt/massdns) | GPL-3.0 | C | 3,680 |
| [d3mondev/puredns](https://github.com/d3mondev/puredns) | GPL-3.0 | Go | 2,275 |
| [projectdiscovery/dnsx](https://github.com/projectdiscovery/dnsx) | MIT | Go | 2,951 |
| [darkoperator/dnsrecon](https://github.com/darkoperator/dnsrecon) | GPL-2.0 | Python | 3,102 |
| [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) | CC-BY-4.0 | Python | 5,871 |
| [punk-security/dnsReaper](https://github.com/punk-security/dnsReaper) | AGPL-3.0 | Python | 2,232 |

**Ports, services, TLS**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [nmap/nmap](https://github.com/nmap/nmap) | NPSL | C | 14,342 |
| [robertdavidgraham/masscan](https://github.com/robertdavidgraham/masscan) | AGPL-3.0 | C | 26,235 |
| [zmap/zmap](https://github.com/zmap/zmap) | Apache-2.0 | C | 6,546 |
| [bee-san/RustScan](https://github.com/bee-san/RustScan) | GPL-3.0 | Rust | 21,007 |
| [projectdiscovery/naabu](https://github.com/projectdiscovery/naabu) | MIT | Go | 6,470 |
| [projectdiscovery/httpx](https://github.com/projectdiscovery/httpx) | MIT | Go | 10,771 |
| [projectdiscovery/tlsx](https://github.com/projectdiscovery/tlsx) | MIT | Go | 1,179 |
| [testssl/testssl.sh](https://github.com/testssl/testssl.sh) | GPL-2.0 | Shell | 9,349 |
| [nabla-c0d3/sslyze](https://github.com/nabla-c0d3/sslyze) | AGPL-3.0 | Python | 3,813 |
| [salesforce/jarm](https://github.com/salesforce/jarm) | BSD-3-Clause | Python | 1,333 |
| [FoxIO-LLC/ja4](https://github.com/FoxIO-LLC/ja4) | BSD-3-Clause, FoxIO | Zeek | 2,219 |
| [projectdiscovery/cdncheck](https://github.com/projectdiscovery/cdncheck) | MIT | Go | 1,005 |

**Pages, scripts and old addresses**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [projectdiscovery/katana](https://github.com/projectdiscovery/katana) | MIT | Go | 18,036 |
| [hakluke/hakrawler](https://github.com/hakluke/hakrawler) | GPL-3.0 | Go | 5,184 |
| [jaeles-project/gospider](https://github.com/jaeles-project/gospider) | MIT | Go | 3,024 |
| [s0md3v/Photon](https://github.com/s0md3v/Photon) | GPL-3.0 | Python | 13,503 |
| [lc/gau](https://github.com/lc/gau) | MIT | Go | 5,226 |
| [tomnomnom/waybackurls](https://github.com/tomnomnom/waybackurls) | none given | Go | 4,631 |
| [xnl-h4ck3r/waymore](https://github.com/xnl-h4ck3r/waymore) | MIT | Python | 2,840 |
| [GerbenJavado/LinkFinder](https://github.com/GerbenJavado/LinkFinder) | MIT | Python | 4,488 |
| [m4ll0k/SecretFinder](https://github.com/m4ll0k/SecretFinder) | GPL-3.0 | Python | 2,582 |
| [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Go | 32,051 |
| [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) | AGPL-3.0 | Go | 30,305 |
| [s0md3v/Arjun](https://github.com/s0md3v/Arjun) | AGPL-3.0 | Python | 6,482 |

**Hidden content and technologies**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [epi052/feroxbuster](https://github.com/epi052/feroxbuster) | MIT | Rust | 8,245 |
| [ffuf/ffuf](https://github.com/ffuf/ffuf) | MIT | Go | 17,265 |
| [OJ/gobuster](https://github.com/OJ/gobuster) | Apache-2.0 | Go | 14,439 |
| [maurosoria/dirsearch](https://github.com/maurosoria/dirsearch) | none given | Python | 15,199 |
| [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) | MIT | PHP | 75,498 |
| [urbanadventurer/WhatWeb](https://github.com/urbanadventurer/WhatWeb) | GPL-2.0 | Ruby | 7,096 |
| [projectdiscovery/wappalyzergo](https://github.com/projectdiscovery/wappalyzergo) | MIT | Go | 1,142 |
| [EnableSecurity/wafw00f](https://github.com/EnableSecurity/wafw00f) | BSD-3-Clause | Python | 6,631 |
| [mdn/mdn-http-observatory](https://github.com/mdn/mdn-http-observatory) | MPL-2.0 | JavaScript | 152 |

**WiFi and networks**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [kismetwireless/kismet](https://github.com/kismetwireless/kismet) | GPL-2.0 | C++ | 2,315 |
| [aircrack-ng/aircrack-ng](https://github.com/aircrack-ng/aircrack-ng) | GPL-2.0 | C | 8,105 |
| [derv82/wifite2](https://github.com/derv82/wifite2) | GPL-2.0 | Python | 8,328 |
| [bettercap/bettercap](https://github.com/bettercap/bettercap) | GPL-3.0 | Go | 20,486 |
| [VREMSoftwareDevelopment/WiFiAnalyzer](https://github.com/VREMSoftwareDevelopment/WiFiAnalyzer) | GPL-3.0 | Kotlin | 5,204 |
| [royhills/arp-scan](https://github.com/royhills/arp-scan) | GPL-3.0 | C | 1,327 |
| [fujiapple852/trippy](https://github.com/fujiapple852/trippy) | Apache-2.0 | Rust | 8,287 |
| [GyulyVGC/sniffnet](https://github.com/GyulyVGC/sniffnet) | Apache-2.0 | Rust | 44,170 |

**Phone numbers**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [google/libphonenumber](https://github.com/google/libphonenumber) | Apache-2.0 | C++ | 18,427 |
| [daviddrysdale/python-phonenumbers](https://github.com/daviddrysdale/python-phonenumbers) | Apache-2.0 | Python | 3,786 |
| [sundowndev/phoneinfoga](https://github.com/sundowndev/phoneinfoga) | GPL-3.0 | Go | 19,081 |
| [megadose/ignorant](https://github.com/megadose/ignorant) | GPL-3.0 | Python | 2,213 |
| [TermuxHackz/X-osint](https://github.com/TermuxHackz/X-osint) | GPL-3.0 | Python | 3,002 |
| [martinvigo/email2phonenumber](https://github.com/martinvigo/email2phonenumber) | MIT | Python | 2,863 |
| [HackUnderway/SearchPhone](https://github.com/HackUnderway/SearchPhone) | MIT | Python | 2,234 |
| [AzizKpln/Gokboru_Intel](https://github.com/AzizKpln/Gokboru_Intel) | MIT | Python | 2,174 |
| [N0rz3/Phunter](https://github.com/N0rz3/Phunter) | GPL-3.0 | Python | 1,271 |
| [spider863644/PhoneNumber-OSINT](https://github.com/spider863644/PhoneNumber-OSINT) | MIT | Python | 931 |
| [whoamitang/numint](https://github.com/whoamitang/numint) | MIT | Python | 187 |

**People and files**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [sherlock-project/sherlock](https://github.com/sherlock-project/sherlock) | MIT | Python | 124,004 |
| [soxoj/maigret](https://github.com/soxoj/maigret) | MIT | Python | 42,181 |
| [WebBreacher/WhatsMyName](https://github.com/WebBreacher/WhatsMyName) | CC-BY-SA-4.0 | data | 3,097 |
| [antoniaci/blackbird](https://github.com/antoniaci/blackbird) | none given | Python | 11,381 |
| [kaifcodec/user-scanner](https://github.com/kaifcodec/user-scanner) | MIT | Python | 6,148 |
| [iojw/socialscan](https://github.com/iojw/socialscan) | MPL-2.0 | Python | 1,886 |
| [Yvesssn/DetectDee](https://github.com/Yvesssn/DetectDee) | Apache-2.0 | Go | 1,846 |
| [JackJuly/linkook](https://github.com/JackJuly/linkook) | MIT | Python | 1,058 |
| [megadose/holehe](https://github.com/megadose/holehe) | GPL-3.0 | Python | 16,112 |
| [exiftool/exiftool](https://github.com/exiftool/exiftool) | GPL-3.0 | Perl | 5,462 |

**Terminal interfaces**

| Project | Licence | Language | Stars |
|---|---|---|---:|
| [Textualize/textual](https://github.com/Textualize/textual) | MIT | Python | 37,949 |
| [ratatui/ratatui](https://github.com/ratatui/ratatui) | MIT | Rust | 23,659 |

Six more phone and username tools were looked at and left out of this list, because they promise
what a phone number cannot tell, or have not been cared for in years.

Also helpful: [Debian on private repositories](https://wiki.debian.org/DebianRepository/SetupWithReprepro),
the [Termux packaging wiki](https://github.com/termux/termux-packages/wiki), and the
[OWASP cheat sheets](https://cheatsheetseries.owasp.org/), which many findings link to.
