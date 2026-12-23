# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Search links about a domain, to open by hand.

Search engines forbid automated queries, so AuRecon only writes the questions.
"""

from __future__ import annotations

from urllib.parse import quote_plus

from aurecon.core.i18n import T
from aurecon.core.targets import registrable

ENGINES = {
    "google": "https://www.google.com/search?q={}",
    "bing": "https://www.bing.com/search?q={}",
    "ddg": "https://duckduckgo.com/?q={}",
    "yandex": "https://yandex.com/search/?text={}",
}

QUESTIONS: list[tuple[T, str]] = [
    (T("Indexed subdomains", "Subdomain yang terindeks"), "site:*.{d} -site:www.{d}"),
    (T("Open folders", "Folder terbuka"), 'site:{d} intitle:"index of"'),
    (T("Documents", "Dokumen"), "site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)"),
    (T("Configuration files", "Berkas konfigurasi"), "site:{d} (ext:env OR ext:ini OR ext:conf OR ext:yml OR ext:xml)"),
    (T("Backups and dumps", "Cadangan dan dump"), "site:{d} (ext:sql OR ext:bak OR ext:old OR ext:zip OR ext:tar)"),
    (T("Log files", "Berkas log"), "site:{d} (ext:log OR inurl:log)"),
    (T("Login pages", "Halaman login"), "site:{d} (inurl:login OR inurl:signin OR inurl:admin)"),
    (T("Error messages", "Pesan error"), 'site:{d} ("SQL syntax" OR "Fatal error" OR "stack trace" OR "Warning: mysql")'),
    (T("Pages with parameters", "Halaman dengan parameter"), "site:{d} (inurl:id= OR inurl:url= OR inurl:file= OR inurl:redirect=)"),
    (T("API documentation", "Dokumentasi API"), "site:{d} (inurl:swagger OR inurl:openapi OR inurl:api-docs OR inurl:graphql)"),
    (T("Code that mentions it", "Kode yang menyebutnya"), '"{d}" (site:github.com OR site:gitlab.com OR site:bitbucket.org)'),
    (T("Pastes that mention it", "Paste yang menyebutnya"), '"{d}" (site:pastebin.com OR site:paste.ee OR site:justpaste.it)'),
    (T("Public boards", "Papan publik"), '"{d}" (site:trello.com OR site:notion.site OR site:docs.google.com)'),
    (T("Cloud storage", "Penyimpanan awan"), '"{d}" (site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com)'),
]

# Services that have their own page about a domain.
PAGES = {
    "crt.sh": "https://crt.sh/?q={d}",
    "Wayback Machine": "https://web.archive.org/web/*/{d}/*",
    "urlscan.io": "https://urlscan.io/domain/{d}",
    "Shodan": "https://www.shodan.io/search?query=hostname%3A{d}",
    "Censys": "https://search.censys.io/search?resource=hosts&q={d}",
    "VirusTotal": "https://www.virustotal.com/gui/domain/{d}",
    "SecurityTrails": "https://securitytrails.com/domain/{d}/dns",
    "BuiltWith": "https://builtwith.com/{d}",
    "GitHub": "https://github.com/search?type=code&q=%22{d}%22",
    "DNSDumpster": "https://dnsdumpster.com/?q={d}",
}


def dorks(host: str, engine: str = "google") -> list[tuple[str, str]]:
    domain = registrable(host)
    out = [(str(title), ENGINES[engine].format(quote_plus(q.format(d=domain)))) for title, q in QUESTIONS]
    return out + [(name, url.format(d=domain)) for name, url in PAGES.items()]
