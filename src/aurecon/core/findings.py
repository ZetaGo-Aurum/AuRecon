# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The catalogue of findings: what it is, why it matters, how to fix it.

Modules report an id and the facts; the words live here, for every language, so
every report says the same thing and a scan can be re-read in another language.
"""

from __future__ import annotations

from dataclasses import dataclass

from aurecon.core.i18n import T
from aurecon.core.models import Finding, Severity

CRITICAL, HIGH, MEDIUM, LOW, INFO = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO


@dataclass(frozen=True, slots=True)
class Entry:
    severity: Severity
    title: T
    about: T
    fix: T
    cwe: int = 0
    ref: str = ""


OWASP = "https://cheatsheetseries.owasp.org/cheatsheets"
MDN = "https://developer.mozilla.org/en-US/docs/Web"

CATALOGUE: dict[str, Entry] = {
    # ---- DNS and domain ----------------------------------------------------
    "dns-axfr": Entry(
        HIGH,
        T("Zone transfer open on {server}"),
        T("Anyone can download the whole DNS zone ({count} records), a complete map of internal and forgotten hosts."),
        T("Allow AXFR only from the addresses of your secondary name servers."),
        200, "https://www.rfc-editor.org/rfc/rfc5936",
    ),
    "dns-lame": Entry(
        HIGH,
        T("Name server {server} does not exist"),
        T("The domain is delegated to a server name that does not resolve. If that name can be registered, someone else could answer for this domain."),
        T("Remove the dead name server at the registrar or restore it."),
        672,
    ),
    "dns-single-ns": Entry(
        LOW,
        T("Only one name server"),
        T("If this server fails, the whole domain disappears."),
        T("Add at least one more name server in a different network."),
        0, "https://www.rfc-editor.org/rfc/rfc2182",
    ),
    "dns-no-caa": Entry(
        INFO,
        T("No CAA record"),
        T("Every certificate authority may issue certificates for this domain."),
        T("Publish a CAA record that names the authorities you use."),
        0, "https://www.rfc-editor.org/rfc/rfc8659",
    ),
    "dns-no-dnssec": Entry(
        INFO,
        T("DNSSEC is not enabled"),
        T("DNS answers are not signed, so forged answers cannot be detected."),
        T("Enable DNSSEC at your DNS provider and publish the DS record."),
        345, "https://www.rfc-editor.org/rfc/rfc9364",
    ),
    "dns-wildcard": Entry(
        INFO,
        T("Wildcard DNS"),
        T("Any made-up subdomain resolves to {ips}. Guessed names were filtered with this in mind."),
        T("Remove the wildcard unless you need it."),
    ),
    "dns-private-ip": Entry(
        LOW,
        T("Public name points to private address {ip}"),
        T("The public DNS reveals internal addressing."),
        T("Serve internal names from an internal DNS view."),
        200,
    ),
    "domain-expiring": Entry(
        MEDIUM,
        T("Domain registration ends in {days} days"),
        T("An expired domain takes down the site and mail, and others can register it."),
        T("Renew it and turn on automatic renewal."),
    ),
    "takeover": Entry(
        HIGH,
        T("Subdomain can be taken over via {service}"),
        T("The name still points to {service}, but nothing is claimed there any more. Whoever claims {cname} controls the content of this subdomain."),
        T("Delete the DNS record, or claim the resource again."),
        672, "https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers",
    ),
    "dangling-cname": Entry(
        LOW,
        T("CNAME points to a name that does not exist"),
        T("{cname} does not resolve. If that name can be registered, the subdomain can be taken over."),
        T("Delete the DNS record if it is no longer used."),
        672, "https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers",
    ),
    # ---- mail ---------------------------------------------------------------
    "mail-no-spf": Entry(
        MEDIUM,
        T("No SPF record"),
        T("Receivers cannot tell which servers may send mail for this domain, which makes forged mail easier."),
        T('Publish a TXT record such as "v=spf1 include:<your provider> -all". Domains without mail: "v=spf1 -all".'),
        290, "https://www.rfc-editor.org/rfc/rfc7208",
    ),
    "mail-spf-open": Entry(
        HIGH,
        T("SPF allows everyone to send ({all})"),
        T("The record ends in {all}, so mail from any server passes or stays neutral."),
        T('End the record with "-all" or "~all".'),
        290, "https://www.rfc-editor.org/rfc/rfc7208",
    ),
    "mail-spf-broken": Entry(
        MEDIUM,
        T("SPF record is invalid"),
        T("{reason} Receivers treat this as an error and ignore the protection."),
        T("Keep exactly one SPF record with at most 10 DNS lookups."),
        290, "https://www.rfc-editor.org/rfc/rfc7208",
    ),
    "mail-no-dmarc": Entry(
        MEDIUM,
        T("No DMARC policy"),
        T("Receivers get no instruction for forged mail that uses this domain as the sender."),
        T('Start with "v=DMARC1; p=none; rua=mailto:..." at _dmarc, then move to quarantine and reject.'),
        290, "https://www.rfc-editor.org/rfc/rfc7489",
    ),
    "mail-dmarc-none": Entry(
        LOW,
        T("DMARC only watches (p=none)"),
        T("Forged mail is reported but still delivered."),
        T("Move to p=quarantine and then p=reject once the reports look right."),
        290, "https://www.rfc-editor.org/rfc/rfc7489",
    ),
    "mail-dkim-weak": Entry(
        LOW,
        T("Weak DKIM key ({bits} bits, selector {selector})"),
        T("Short RSA keys can be broken, after which mail can be signed in your name."),
        T("Rotate to a 2048-bit key."),
        326, "https://www.rfc-editor.org/rfc/rfc8301",
    ),
    # ---- TLS ----------------------------------------------------------------
    "tls-expired": Entry(
        HIGH,
        T("Certificate expired {days} days ago"),
        T("Browsers show a warning, and users learn to click it away."),
        T("Renew the certificate and automate renewal (ACME)."),
        298,
    ),
    "tls-expiring": Entry(
        LOW,
        T("Certificate ends in {days} days"),
        T("If renewal fails, the site becomes unreachable for most visitors."),
        T("Check that automatic renewal works."),
    ),
    "tls-untrusted": Entry(
        MEDIUM,
        T("Certificate is not trusted: {reason}"),
        T("Visitors cannot tell this server from an impostor."),
        T("Use a certificate from a public authority and send the full chain."),
        295,
    ),
    "tls-name": Entry(
        MEDIUM,
        T("Certificate does not cover {host}"),
        T("The certificate is for {names}."),
        T("Add the name to the certificate."),
        297,
    ),
    "tls-weak-key": Entry(
        MEDIUM,
        T("Weak certificate key or signature ({detail})"),
        T("Current guidance asks for RSA 2048 or ECDSA P-256 and SHA-256."),
        T("Reissue the certificate with a modern key."),
        326,
    ),
    "tls-old": Entry(
        MEDIUM,
        T("Outdated protocol offered: {versions}"),
        T("These versions have known weaknesses and were retired by the IETF."),
        T("Offer TLS 1.2 and TLS 1.3 only."),
        327, "https://www.rfc-editor.org/rfc/rfc8996",
    ),
    "tls-weak-cipher": Entry(
        MEDIUM,
        T("Weak cipher accepted: {cipher}"),
        T("The server agreed to a cipher that is broken or has no forward secrecy."),
        T("Allow only AEAD ciphers with ECDHE key exchange."),
        327, "https://ssl-config.mozilla.org/",
    ),
    "tls-no13": Entry(
        INFO,
        T("TLS 1.3 not available"),
        T("TLS 1.3 is faster and removes old weak options."),
        T("Enable TLS 1.3 in the server configuration."),
        0, "https://ssl-config.mozilla.org/",
    ),
    # ---- HTTP hygiene --------------------------------------------------------
    "http-plain": Entry(
        MEDIUM,
        T("Site is served without encryption"),
        T("Everyone on the way can read and change the pages."),
        T("Serve HTTPS and redirect HTTP to it."),
        319,
    ),
    "http-no-redirect": Entry(
        LOW,
        T("HTTP does not redirect to HTTPS"),
        T("Visitors who type the address stay on the unencrypted version."),
        T("Answer every HTTP request with a 301 to HTTPS."),
        319,
    ),
    "hsts-missing": Entry(
        LOW,
        T("HSTS header missing"),
        T("A first visit over HTTP can be intercepted and kept on HTTP."),
        T('Send "Strict-Transport-Security: max-age=31536000; includeSubDomains".'),
        319, f"{MDN}/HTTP/Reference/Headers/Strict-Transport-Security",
    ),
    "hsts-short": Entry(
        INFO,
        T("HSTS lifetime is short ({age} s)"),
        T("Less than 180 days gives little protection to occasional visitors."),
        T("Raise max-age to one year."),
        319, f"{MDN}/HTTP/Reference/Headers/Strict-Transport-Security",
    ),
    "csp-missing": Entry(
        LOW,
        T("No Content-Security-Policy"),
        T("There is no second line of defence when a script injection gets through."),
        T("Introduce a policy in report-only mode first, then enforce it."),
        693, f"{OWASP}/Content_Security_Policy_Cheat_Sheet.html",
    ),
    "csp-weak": Entry(
        INFO,
        T("Content-Security-Policy is permissive: {detail}"),
        T("These sources let injected scripts run anyway."),
        T("Use nonces or hashes instead of unsafe-inline and wildcards."),
        693, f"{OWASP}/Content_Security_Policy_Cheat_Sheet.html",
    ),
    "frame-missing": Entry(
        LOW,
        T("Page can be framed by other sites"),
        T("Neither X-Frame-Options nor frame-ancestors is set, which allows clickjacking."),
        T("Send \"Content-Security-Policy: frame-ancestors 'self'\"."),
        1021, f"{OWASP}/Clickjacking_Defense_Cheat_Sheet.html",
    ),
    "nosniff-missing": Entry(
        INFO,
        T("X-Content-Type-Options missing"),
        T("Browsers may guess a file type and run something that was meant to be data."),
        T('Send "X-Content-Type-Options: nosniff".'),
        693, f"{MDN}/HTTP/Reference/Headers/X-Content-Type-Options",
    ),
    "referrer-missing": Entry(
        INFO,
        T("Referrer-Policy missing"),
        T("The browser's default applies. Old browsers send full addresses to other sites."),
        T('Send "Referrer-Policy: strict-origin-when-cross-origin".'),
        200, f"{MDN}/HTTP/Reference/Headers/Referrer-Policy",
    ),
    "cookie-secure": Entry(
        MEDIUM,
        T("Cookie {name} may travel unencrypted"),
        T("The Secure attribute is missing."),
        T("Add Secure to every cookie of an HTTPS site."),
        614, f"{OWASP}/Session_Management_Cheat_Sheet.html",
    ),
    "cookie-httponly": Entry(
        LOW,
        T("Scripts can read session cookie {name}"),
        T("The HttpOnly attribute is missing, so a script injection can steal the session."),
        T("Add HttpOnly to session cookies."),
        1004, f"{OWASP}/Session_Management_Cheat_Sheet.html",
    ),
    "cookie-samesite": Entry(
        INFO,
        T("Cookie {name} has no SameSite attribute"),
        T("Behaviour differs between browsers for requests from other sites."),
        T("Set SameSite=Lax, or Strict where possible."),
        1275, f"{OWASP}/Session_Management_Cheat_Sheet.html",
    ),
    "server-version": Entry(
        INFO,
        T("Server announces its exact version: {banner}"),
        T("Known weaknesses can be looked up without testing."),
        T("Hide the version (nginx: server_tokens off; PHP: expose_php = Off)."),
        200,
    ),
    "cors-reflect": Entry(
        HIGH,
        T("CORS trusts any website with credentials"),
        T("The server mirrors a foreign Origin and allows credentials. Any site a logged-in user visits can read their data here."),
        T("Compare Origin with a fixed list of trusted sites."),
        942, f"{MDN}/HTTP/Guides/CORS",
    ),
    "cors-null": Entry(
        MEDIUM,
        T('CORS trusts the origin "null"'),
        T("Sandboxed frames of any site have this origin."),
        T('Never allow "null" together with credentials.'),
        942, f"{MDN}/HTTP/Guides/CORS",
    ),
    "trace-enabled": Entry(
        LOW,
        T("TRACE method enabled"),
        T("The server echoes request headers, including ones added by proxies."),
        T("Turn TRACE off (Apache: TraceEnable off)."),
        200,
    ),
    "mixed-content": Entry(
        LOW,
        T("Secure page loads {count} insecure resources"),
        T("Parts loaded over HTTP can be changed on the way."),
        T("Load everything over HTTPS."),
        319, f"{MDN}/Security/Mixed_content",
    ),
    "sri-missing": Entry(
        INFO,
        T("{count} third-party scripts without integrity check"),
        T("If {hosts} is compromised, its code runs on this site."),
        T("Add integrity attributes or host the files yourself."),
        353, f"{MDN}/Security/Subresource_Integrity",
    ),
    "security-txt": Entry(
        INFO,
        T("No security.txt"),
        T("Researchers do not know where to report a problem."),
        T("Publish /.well-known/security.txt with a contact."),
        0, "https://securitytxt.org/",
    ),
    # ---- content --------------------------------------------------------------
    "login-plain": Entry(
        HIGH,
        T("Password form without encryption"),
        T("Passwords entered here travel in clear text."),
        T("Serve the form and its target over HTTPS."),
        319,
    ),
    "directory-listing": Entry(
        MEDIUM,
        T("Directory listing"),
        T("The server shows every file in this folder."),
        T("Turn listings off (nginx: autoindex off; Apache: Options -Indexes)."),
        548,
    ),
    "error-leak": Entry(
        MEDIUM,
        T("Error page reveals internals ({kind})"),
        T("Paths, queries or stack traces help an attacker to understand the application."),
        T("Show a generic page and log details on the server."),
        209, f"{OWASP}/Error_Handling_Cheat_Sheet.html",
    ),
    "internal-address": Entry(
        LOW,
        T("Internal address disclosed: {value}"),
        T("It shows how the network behind the site is built."),
        T("Remove internal addresses from public pages and scripts."),
        200,
    ),
    "secret": Entry(
        HIGH,
        T("{name} exposed"),
        T("A credential is readable for everyone who opens this file. The value is masked here; it was not tried out."),
        T("Revoke it now, then move it to the server side. Removing it from the page is not enough."),
        798, f"{OWASP}/Secrets_Management_Cheat_Sheet.html",
    ),
    "public-key": Entry(
        INFO,
        T("{name} in the page"),
        T("This key is meant to be public, but must be restricted by domain, app or quota."),
        T("Check its restrictions in the provider's console."),
        0,
    ),
    "source-map": Entry(
        LOW,
        T("Source map exposes the original code ({count} files)"),
        T("Readable sources with comments and folder names are public."),
        T("Do not deploy .map files, or restrict them."),
        540,
    ),
    "library-old": Entry(
        MEDIUM,
        T("{library} {version} has known weaknesses"),
        T("{issue} Fixed in {fixed}. Whether it can be used here depends on how the page uses the library."),
        T("Update to the current version."),
        1395,
    ),
    "robots-hint": Entry(
        INFO,
        T("robots.txt points at sensitive paths"),
        T("The file tells search engines, and everyone else, where not to look."),
        T("Protect these paths with a login; robots.txt is not access control."),
        200,
    ),
    "redirect-param": Entry(
        INFO,
        T("Parameter {name} takes an address"),
        T("Parameters like this are a common place for open redirects and server-side requests. Not tested."),
        T("Accept only addresses from a fixed list."),
        601, f"{OWASP}/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    ),
    "exposed-git": Entry(
        HIGH,
        T("Version control folder is public ({kind})"),
        T("The complete source code and its history can be rebuilt from it, often including passwords."),
        T("Block access to the folder and rotate every secret that was ever committed."),
        527,
    ),
    "exposed-env": Entry(
        CRITICAL,
        T("Environment file with credentials is public"),
        T("Files like this usually hold database passwords and API keys. Found keys: {keys}."),
        T("Remove it from the web root and rotate all credentials in it."),
        538,
    ),
    "exposed-config": Entry(
        HIGH,
        T("Configuration file is public"),
        T("It describes how the application is set up and may contain credentials."),
        T("Move it out of the web root."),
        538,
    ),
    "exposed-backup": Entry(
        HIGH,
        T("Backup file is public ({size})"),
        T("Backups contain source code or data that the site itself never shows."),
        T("Delete it from the web root and store backups elsewhere."),
        530,
    ),
    "exposed-database": Entry(
        CRITICAL,
        T("Database dump is public ({size})"),
        T("The data can be downloaded by anyone."),
        T("Delete it, check the access log and treat the data as leaked."),
        530,
    ),
    "exposed-key": Entry(
        CRITICAL,
        T("Private key is public"),
        T("Whoever has it can log in or impersonate the server."),
        T("Replace the key and revoke certificates that use it."),
        321,
    ),
    "exposed-debug": Entry(
        HIGH,
        T("Debug interface is public ({name})"),
        T("Debug tools show configuration and requests, and some of them run code."),
        T("Turn debug mode off in production."),
        215,
    ),
    "exposed-info": Entry(
        MEDIUM,
        T("{name} is public"),
        T("It reveals versions, paths, clients or internal state."),
        T("Restrict it to administrators."),
        200,
    ),
    "exposed-log": Entry(
        MEDIUM,
        T("Log file is public ({size})"),
        T("Logs contain addresses, errors and sometimes session tokens."),
        T("Move logs out of the web root."),
        532,
    ),
    "exposed-file": Entry(
        LOW,
        T("Internal file is public: {name}"),
        T("It is harmless on its own but tells an attacker more about the project."),
        T("Remove files that visitors do not need."),
        538,
    ),
    "admin-panel": Entry(
        INFO,
        T("Administration page reachable: {name}"),
        T("Everyone can try passwords here."),
        T("Limit it by address or VPN and require a second factor."),
        284,
    ),
    # ---- API ------------------------------------------------------------------
    "api-docs": Entry(
        INFO,
        T("API description is public ({count} operations)"),
        T("Useful for developers, and a complete list of targets for everyone else."),
        T("Publish it on purpose or not at all, and check that every operation needs authorisation."),
        200,
    ),
    "graphql-introspection": Entry(
        LOW,
        T("GraphQL introspection enabled ({count} types)"),
        T("The complete schema, including unused and internal fields, can be read."),
        T("Turn introspection off in production."),
        200, f"{OWASP}/GraphQL_Cheat_Sheet.html",
    ),
    "bucket-public": Entry(
        HIGH,
        T("Storage bucket can be listed ({provider})"),
        T("The names of all stored files are public, and often the files too."),
        T("Block public access in the bucket settings."),
        284,
    ),
    # ---- network ----------------------------------------------------------------
    "port-database": Entry(
        HIGH,
        T("{service} is reachable on port {port}"),
        T("Databases belong behind a firewall. Every weak password or new flaw becomes an entry."),
        T("Bind it to an internal address and block the port."),
        284,
    ),
    "port-noauth": Entry(
        CRITICAL,
        T("{service} on port {port} answers without a password"),
        T("The service replied to a harmless greeting without asking who we are. Data can be read or changed by anyone."),
        T("Require authentication and block the port from outside."),
        306,
    ),
    "port-remote": Entry(
        MEDIUM,
        T("Remote access {service} is reachable on port {port}"),
        T("Remote desktops and consoles are attacked around the clock."),
        T("Put it behind a VPN."),
        284,
    ),
    "port-plain": Entry(
        LOW,
        T("{service} on port {port} sends passwords in clear text"),
        T("The protocol has no encryption of its own."),
        T("Switch to the encrypted variant (SFTP, SSH, IMAPS...)."),
        319,
    ),
    "port-smb": Entry(
        HIGH,
        T("File sharing (SMB) is reachable from outside"),
        T("SMB has a long history of remote attacks and never belongs on the internet."),
        T("Block ports 139 and 445 at the border."),
        284,
    ),
    "known-cves": Entry(
        MEDIUM,
        T("Shodan lists {count} known CVEs for this address"),
        T("Derived from version numbers and not verified. Distributions often fix flaws without changing the version."),
        T("Check the listed CVEs against the installed packages and update."),
        1395, "https://nvd.nist.gov/",
    ),
    "upnp-public": Entry(
        MEDIUM,
        T("UPnP answers from outside"),
        T("UPnP is meant for the local network. From outside it helps to open ports and to amplify attacks."),
        T("Turn UPnP off on the outside interface."),
        284,
    ),
    "snmp-public": Entry(
        HIGH,
        T('SNMP answers to the community "public"'),
        T("Device names, interfaces and processes can be read."),
        T("Use SNMPv3 or block port 161."),
        284,
    ),
    # ---- WiFi --------------------------------------------------------------------
    "wifi-open": Entry(
        HIGH,
        T("Open network"),
        T("Traffic is not encrypted and everyone in range can read along."),
        T("Use WPA3, or WPA2 with a long passphrase. For guests: Enhanced Open (OWE)."),
        311,
    ),
    "wifi-wep": Entry(
        CRITICAL,
        T("WEP encryption"),
        T("WEP has been broken since 2001 and falls within minutes."),
        T("Switch to WPA2 or WPA3. Replace devices that only support WEP."),
        327,
    ),
    "wifi-wpa1": Entry(
        MEDIUM,
        T("Outdated WPA/TKIP allowed"),
        T("TKIP is deprecated and weakens the network for all devices."),
        T("Allow only WPA2-AES (CCMP) or WPA3."),
        327,
    ),
    "wifi-wps": Entry(
        MEDIUM,
        T("WPS is enabled"),
        T("The eight-digit WPS PIN can be guessed on many routers, which reveals the passphrase."),
        T("Turn WPS off in the router settings."),
        307,
    ),
    "wifi-no-pmf": Entry(
        LOW,
        T("Management frames are not protected"),
        T("Devices can be disconnected by forged frames."),
        T("Enable PMF (802.11w), which WPA3 always uses."),
        345,
    ),
    "wifi-twin": Entry(
        HIGH,
        T("Two networks share a name but not their security"),
        T("{ssid} is announced as {a} and as {b}. That can be a second router with other settings, or an impostor."),
        T("Compare the listed BSSIDs with your own access points."),
        290,
    ),
    "wifi-default": Entry(
        INFO,
        T("Default network name"),
        T("The name reveals the provider or router model, and often that the default passphrase is still in use."),
        T("Choose your own name and passphrase."),
        1392,
    ),
    "wifi-crowded": Entry(
        INFO,
        T("Channel {channel} is crowded ({count} networks)"),
        T("Networks on the same or overlapping channels slow each other down."),
        T("Move to channel {better}."),
    ),
    # ---- people and files ----------------------------------------------------------
    "email-breach": Entry(
        HIGH,
        T("Address appears in {count} data breaches"),
        T("Passwords used at that time must be considered known: {names}."),
        T("Change reused passwords and turn on two-factor login."),
        0, "https://haveibeenpwned.com/",
    ),
    "email-disposable": Entry(
        INFO,
        T("Disposable mail provider"),
        T("Mailboxes at {domain} are temporary and often public."),
        T("Do not send anything confidential to this address."),
    ),
    "meta-location": Entry(
        MEDIUM,
        T("File contains a location ({place})"),
        T("The coordinates show where the picture was taken."),
        T("Strip metadata before publishing."),
        1230,
    ),
    "meta-person": Entry(
        LOW,
        T("File names a person or computer: {names}"),
        T("Author fields often equal login names."),
        T("Strip metadata before publishing."),
        1230,
    ),
}  # fmt: skip


def describe(f: Finding) -> tuple[str, str, str]:
    """(title, description, fix) of a finding in the current language."""
    entry = CATALOGUE.get(f.id)
    if entry is None:  # written by a plugin or a newer version
        return f.id, str(f.vars.get("about", "")), str(f.vars.get("fix", ""))
    return entry.title.format(**f.vars), entry.about.format(**f.vars), entry.fix.format(**f.vars)
