# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The catalogue of findings: what it is, why it matters, how to fix it.

Modules report an id and the facts; the words live here, in both languages, so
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
        T("Zone transfer open on {server}", "Zone transfer terbuka di {server}"),
        T("Anyone can download the whole DNS zone ({count} records), a complete map of internal and forgotten hosts.",
          "Siapa pun bisa mengunduh seluruh zona DNS ({count} record), yaitu peta lengkap host internal dan yang terlupakan."),
        T("Allow AXFR only from the addresses of your secondary name servers.",
          "Izinkan AXFR hanya dari alamat name server sekunder Anda."),
        200, "https://www.rfc-editor.org/rfc/rfc5936",
    ),
    "dns-lame": Entry(
        HIGH,
        T("Name server {server} does not exist", "Name server {server} tidak ada"),
        T("The domain is delegated to a server name that does not resolve. If that name can be registered, someone else could answer for this domain.",
          "Domain didelegasikan ke nama server yang tidak punya alamat. Bila nama itu bisa didaftarkan orang lain, mereka dapat menjawab atas nama domain ini."),
        T("Remove the dead name server at the registrar or restore it.", "Hapus name server mati di registrar atau hidupkan kembali."),
        672,
    ),
    "dns-single-ns": Entry(
        LOW,
        T("Only one name server", "Hanya satu name server"),
        T("If this server fails, the whole domain disappears.", "Bila server ini mati, seluruh domain ikut hilang."),
        T("Add at least one more name server in a different network.", "Tambahkan minimal satu name server lagi di jaringan berbeda."),
        0, "https://www.rfc-editor.org/rfc/rfc2182",
    ),
    "dns-no-caa": Entry(
        INFO,
        T("No CAA record", "Tidak ada record CAA"),
        T("Every certificate authority may issue certificates for this domain.", "Semua otoritas sertifikat boleh menerbitkan sertifikat untuk domain ini."),
        T("Publish a CAA record that names the authorities you use.", "Terbitkan record CAA yang menyebut otoritas yang Anda pakai."),
        0, "https://www.rfc-editor.org/rfc/rfc8659",
    ),
    "dns-no-dnssec": Entry(
        INFO,
        T("DNSSEC is not enabled", "DNSSEC belum aktif"),
        T("DNS answers are not signed, so forged answers cannot be detected.", "Jawaban DNS tidak ditandatangani, sehingga jawaban palsu tidak terdeteksi."),
        T("Enable DNSSEC at your DNS provider and publish the DS record.", "Aktifkan DNSSEC di penyedia DNS dan terbitkan record DS."),
        345, "https://www.rfc-editor.org/rfc/rfc9364",
    ),
    "dns-wildcard": Entry(
        INFO,
        T("Wildcard DNS", "DNS wildcard"),
        T("Any made-up subdomain resolves to {ips}. Guessed names were filtered with this in mind.",
          "Subdomain apa pun, termasuk yang tidak ada, mengarah ke {ips}. Hasil tebakan nama sudah disaring dengan memperhitungkan ini."),
        T("Remove the wildcard unless you need it.", "Hapus wildcard bila tidak diperlukan."),
    ),
    "dns-private-ip": Entry(
        LOW,
        T("Public name points to private address {ip}", "Nama publik mengarah ke alamat privat {ip}"),
        T("The public DNS reveals internal addressing.", "DNS publik membocorkan pengalamatan jaringan internal."),
        T("Serve internal names from an internal DNS view.", "Layani nama internal dari DNS internal saja."),
        200,
    ),
    "domain-expiring": Entry(
        MEDIUM,
        T("Domain registration ends in {days} days", "Registrasi domain habis dalam {days} hari"),
        T("An expired domain takes down the site and mail, and others can register it.", "Domain yang kedaluwarsa mematikan situs dan email, lalu bisa didaftarkan orang lain."),
        T("Renew it and turn on automatic renewal.", "Perpanjang dan aktifkan perpanjangan otomatis."),
    ),
    "takeover": Entry(
        HIGH,
        T("Subdomain can be taken over via {service}", "Subdomain bisa diambil alih lewat {service}"),
        T("The name still points to {service}, but nothing is claimed there any more. Whoever claims {cname} controls the content of this subdomain.",
          "Nama ini masih mengarah ke {service}, padahal di sana sudah tidak ada pemiliknya. Siapa pun yang mengklaim {cname} menguasai isi subdomain ini."),
        T("Delete the DNS record, or claim the resource again.", "Hapus record DNS-nya, atau klaim kembali sumber dayanya."),
        672, "https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers",
    ),
    "dangling-cname": Entry(
        LOW,
        T("CNAME points to a name that does not exist", "CNAME mengarah ke nama yang tidak ada"),
        T("{cname} does not resolve. If that name can be registered, the subdomain can be taken over.",
          "{cname} tidak punya alamat. Bila nama itu bisa didaftarkan, subdomain ini dapat diambil alih."),
        T("Delete the DNS record if it is no longer used.", "Hapus record DNS bila sudah tidak dipakai."),
        672, "https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers",
    ),
    # ---- mail ---------------------------------------------------------------
    "mail-no-spf": Entry(
        MEDIUM,
        T("No SPF record", "Tidak ada record SPF"),
        T("Receivers cannot tell which servers may send mail for this domain, which makes forged mail easier.",
          "Penerima tidak tahu server mana yang boleh mengirim email atas nama domain ini, sehingga email palsu lebih mudah lolos."),
        T('Publish a TXT record such as "v=spf1 include:<your provider> -all". Domains without mail: "v=spf1 -all".',
          'Terbitkan record TXT, misalnya "v=spf1 include:<penyedia Anda> -all". Domain tanpa email: "v=spf1 -all".'),
        290, "https://www.rfc-editor.org/rfc/rfc7208",
    ),
    "mail-spf-open": Entry(
        HIGH,
        T("SPF allows everyone to send ({all})", "SPF mengizinkan siapa pun mengirim ({all})"),
        T("The record ends in {all}, so mail from any server passes or stays neutral.", "Record diakhiri {all}, jadi email dari server mana pun lolos atau dianggap netral."),
        T('End the record with "-all" or "~all".', 'Akhiri record dengan "-all" atau "~all".'),
        290, "https://www.rfc-editor.org/rfc/rfc7208",
    ),
    "mail-spf-broken": Entry(
        MEDIUM,
        T("SPF record is invalid", "Record SPF tidak valid"),
        T("{reason} Receivers treat this as an error and ignore the protection.", "{reason} Penerima menganggapnya error dan mengabaikan perlindungannya."),
        T("Keep exactly one SPF record with at most 10 DNS lookups.", "Pertahankan tepat satu record SPF dengan maksimal 10 pencarian DNS."),
        290, "https://www.rfc-editor.org/rfc/rfc7208",
    ),
    "mail-no-dmarc": Entry(
        MEDIUM,
        T("No DMARC policy", "Tidak ada kebijakan DMARC"),
        T("Receivers get no instruction for forged mail that uses this domain as the sender.", "Penerima tidak mendapat petunjuk untuk email palsu yang memakai domain ini sebagai pengirim."),
        T('Start with "v=DMARC1; p=none; rua=mailto:..." at _dmarc, then move to quarantine and reject.',
          'Mulai dengan "v=DMARC1; p=none; rua=mailto:..." di _dmarc, lalu naikkan ke quarantine dan reject.'),
        290, "https://www.rfc-editor.org/rfc/rfc7489",
    ),
    "mail-dmarc-none": Entry(
        LOW,
        T("DMARC only watches (p=none)", "DMARC hanya memantau (p=none)"),
        T("Forged mail is reported but still delivered.", "Email palsu dilaporkan tetapi tetap terkirim."),
        T("Move to p=quarantine and then p=reject once the reports look right.", "Naikkan ke p=quarantine lalu p=reject setelah laporannya beres."),
        290, "https://www.rfc-editor.org/rfc/rfc7489",
    ),
    "mail-dkim-weak": Entry(
        LOW,
        T("Weak DKIM key ({bits} bits, selector {selector})", "Kunci DKIM lemah ({bits} bit, selector {selector})"),
        T("Short RSA keys can be broken, after which mail can be signed in your name.", "Kunci RSA pendek bisa dipecahkan, lalu email dapat ditandatangani atas nama Anda."),
        T("Rotate to a 2048-bit key.", "Ganti ke kunci 2048 bit."),
        326, "https://www.rfc-editor.org/rfc/rfc8301",
    ),
    # ---- TLS ----------------------------------------------------------------
    "tls-expired": Entry(
        HIGH,
        T("Certificate expired {days} days ago", "Sertifikat kedaluwarsa {days} hari lalu"),
        T("Browsers show a warning, and users learn to click it away.", "Browser menampilkan peringatan, dan pengguna jadi terbiasa mengabaikannya."),
        T("Renew the certificate and automate renewal (ACME).", "Perbarui sertifikat dan otomatiskan pembaruannya (ACME)."),
        298,
    ),
    "tls-expiring": Entry(
        LOW,
        T("Certificate ends in {days} days", "Sertifikat habis dalam {days} hari"),
        T("If renewal fails, the site becomes unreachable for most visitors.", "Bila pembaruan gagal, situs tidak bisa dibuka oleh kebanyakan pengunjung."),
        T("Check that automatic renewal works.", "Pastikan pembaruan otomatis berjalan."),
    ),
    "tls-untrusted": Entry(
        MEDIUM,
        T("Certificate is not trusted: {reason}", "Sertifikat tidak dipercaya: {reason}"),
        T("Visitors cannot tell this server from an impostor.", "Pengunjung tidak bisa membedakan server ini dari peniru."),
        T("Use a certificate from a public authority and send the full chain.", "Pakai sertifikat dari otoritas publik dan kirim rantai lengkapnya."),
        295,
    ),
    "tls-name": Entry(
        MEDIUM,
        T("Certificate does not cover {host}", "Sertifikat tidak mencakup {host}"),
        T("The certificate is for {names}.", "Sertifikat ini untuk {names}."),
        T("Add the name to the certificate.", "Tambahkan nama ini ke sertifikat."),
        297,
    ),
    "tls-weak-key": Entry(
        MEDIUM,
        T("Weak certificate key or signature ({detail})", "Kunci atau tanda tangan sertifikat lemah ({detail})"),
        T("Current guidance asks for RSA 2048 or ECDSA P-256 and SHA-256.", "Panduan saat ini meminta RSA 2048 atau ECDSA P-256 dengan SHA-256."),
        T("Reissue the certificate with a modern key.", "Terbitkan ulang sertifikat dengan kunci modern."),
        326,
    ),
    "tls-old": Entry(
        MEDIUM,
        T("Outdated protocol offered: {versions}", "Protokol usang masih dilayani: {versions}"),
        T("These versions have known weaknesses and were retired by the IETF.", "Versi ini punya kelemahan yang sudah diketahui dan dipensiunkan IETF."),
        T("Offer TLS 1.2 and TLS 1.3 only.", "Layani hanya TLS 1.2 dan TLS 1.3."),
        327, "https://www.rfc-editor.org/rfc/rfc8996",
    ),
    "tls-weak-cipher": Entry(
        MEDIUM,
        T("Weak cipher accepted: {cipher}", "Cipher lemah diterima: {cipher}"),
        T("The server agreed to a cipher that is broken or has no forward secrecy.", "Server menyetujui cipher yang sudah rusak atau tanpa forward secrecy."),
        T("Allow only AEAD ciphers with ECDHE key exchange.", "Izinkan hanya cipher AEAD dengan pertukaran kunci ECDHE."),
        327, "https://ssl-config.mozilla.org/",
    ),
    "tls-no13": Entry(
        INFO,
        T("TLS 1.3 not available", "TLS 1.3 belum tersedia"),
        T("TLS 1.3 is faster and removes old weak options.", "TLS 1.3 lebih cepat dan membuang opsi lama yang lemah."),
        T("Enable TLS 1.3 in the server configuration.", "Aktifkan TLS 1.3 di konfigurasi server."),
        0, "https://ssl-config.mozilla.org/",
    ),
    # ---- HTTP hygiene --------------------------------------------------------
    "http-plain": Entry(
        MEDIUM,
        T("Site is served without encryption", "Situs dilayani tanpa enkripsi"),
        T("Everyone on the way can read and change the pages.", "Siapa pun di jalur jaringan bisa membaca dan mengubah halaman."),
        T("Serve HTTPS and redirect HTTP to it.", "Layani HTTPS dan alihkan HTTP ke sana."),
        319,
    ),
    "http-no-redirect": Entry(
        LOW,
        T("HTTP does not redirect to HTTPS", "HTTP tidak dialihkan ke HTTPS"),
        T("Visitors who type the address stay on the unencrypted version.", "Pengunjung yang mengetik alamat tetap di versi tanpa enkripsi."),
        T("Answer every HTTP request with a 301 to HTTPS.", "Jawab semua request HTTP dengan 301 ke HTTPS."),
        319,
    ),
    "hsts-missing": Entry(
        LOW,
        T("HSTS header missing", "Header HSTS tidak ada"),
        T("A first visit over HTTP can be intercepted and kept on HTTP.", "Kunjungan pertama lewat HTTP bisa dicegat dan ditahan di HTTP."),
        T('Send "Strict-Transport-Security: max-age=31536000; includeSubDomains".', 'Kirim "Strict-Transport-Security: max-age=31536000; includeSubDomains".'),
        319, f"{MDN}/HTTP/Reference/Headers/Strict-Transport-Security",
    ),
    "hsts-short": Entry(
        INFO,
        T("HSTS lifetime is short ({age} s)", "Masa berlaku HSTS pendek ({age} detik)"),
        T("Less than 180 days gives little protection to occasional visitors.", "Kurang dari 180 hari hampir tidak melindungi pengunjung yang jarang datang."),
        T("Raise max-age to one year.", "Naikkan max-age menjadi satu tahun."),
        319, f"{MDN}/HTTP/Reference/Headers/Strict-Transport-Security",
    ),
    "csp-missing": Entry(
        LOW,
        T("No Content-Security-Policy", "Tidak ada Content-Security-Policy"),
        T("There is no second line of defence when a script injection gets through.", "Tidak ada lapis pertahanan kedua bila ada injeksi skrip yang lolos."),
        T("Introduce a policy in report-only mode first, then enforce it.", "Mulai dengan mode report-only, lalu terapkan penuh."),
        693, f"{OWASP}/Content_Security_Policy_Cheat_Sheet.html",
    ),
    "csp-weak": Entry(
        INFO,
        T("Content-Security-Policy is permissive: {detail}", "Content-Security-Policy longgar: {detail}"),
        T("These sources let injected scripts run anyway.", "Sumber ini membuat skrip hasil injeksi tetap bisa berjalan."),
        T("Use nonces or hashes instead of unsafe-inline and wildcards.", "Pakai nonce atau hash, bukan unsafe-inline dan wildcard."),
        693, f"{OWASP}/Content_Security_Policy_Cheat_Sheet.html",
    ),
    "frame-missing": Entry(
        LOW,
        T("Page can be framed by other sites", "Halaman bisa dibingkai situs lain"),
        T("Neither X-Frame-Options nor frame-ancestors is set, which allows clickjacking.", "X-Frame-Options maupun frame-ancestors tidak dipasang, sehingga clickjacking dimungkinkan."),
        T("Send \"Content-Security-Policy: frame-ancestors 'self'\".", "Kirim \"Content-Security-Policy: frame-ancestors 'self'\"."),
        1021, f"{OWASP}/Clickjacking_Defense_Cheat_Sheet.html",
    ),
    "nosniff-missing": Entry(
        INFO,
        T("X-Content-Type-Options missing", "X-Content-Type-Options tidak ada"),
        T("Browsers may guess a file type and run something that was meant to be data.", "Browser bisa menebak jenis berkas lalu menjalankan sesuatu yang seharusnya data."),
        T('Send "X-Content-Type-Options: nosniff".', 'Kirim "X-Content-Type-Options: nosniff".'),
        693, f"{MDN}/HTTP/Reference/Headers/X-Content-Type-Options",
    ),
    "referrer-missing": Entry(
        INFO,
        T("Referrer-Policy missing", "Referrer-Policy tidak ada"),
        T("The browser's default applies. Old browsers send full addresses to other sites.", "Aturan bawaan browser yang berlaku. Browser lama mengirim alamat lengkap ke situs lain."),
        T('Send "Referrer-Policy: strict-origin-when-cross-origin".', 'Kirim "Referrer-Policy: strict-origin-when-cross-origin".'),
        200, f"{MDN}/HTTP/Reference/Headers/Referrer-Policy",
    ),
    "cookie-secure": Entry(
        MEDIUM,
        T("Cookie {name} may travel unencrypted", "Cookie {name} bisa terkirim tanpa enkripsi"),
        T("The Secure attribute is missing.", "Atribut Secure tidak ada."),
        T("Add Secure to every cookie of an HTTPS site.", "Tambahkan Secure ke semua cookie situs HTTPS."),
        614, f"{OWASP}/Session_Management_Cheat_Sheet.html",
    ),
    "cookie-httponly": Entry(
        LOW,
        T("Scripts can read session cookie {name}", "Skrip bisa membaca cookie sesi {name}"),
        T("The HttpOnly attribute is missing, so a script injection can steal the session.", "Atribut HttpOnly tidak ada, jadi injeksi skrip bisa mencuri sesi."),
        T("Add HttpOnly to session cookies.", "Tambahkan HttpOnly ke cookie sesi."),
        1004, f"{OWASP}/Session_Management_Cheat_Sheet.html",
    ),
    "cookie-samesite": Entry(
        INFO,
        T("Cookie {name} has no SameSite attribute", "Cookie {name} tanpa atribut SameSite"),
        T("Behaviour differs between browsers for requests from other sites.", "Perilakunya berbeda antar browser untuk request dari situs lain."),
        T("Set SameSite=Lax, or Strict where possible.", "Pasang SameSite=Lax, atau Strict bila memungkinkan."),
        1275, f"{OWASP}/Session_Management_Cheat_Sheet.html",
    ),
    "server-version": Entry(
        INFO,
        T("Server announces its exact version: {banner}", "Server menyebut versi persisnya: {banner}"),
        T("Known weaknesses can be looked up without testing.", "Kelemahan yang sudah diketahui bisa dicari tanpa perlu menguji."),
        T("Hide the version (nginx: server_tokens off; PHP: expose_php = Off).", "Sembunyikan versi (nginx: server_tokens off; PHP: expose_php = Off)."),
        200,
    ),
    "cors-reflect": Entry(
        HIGH,
        T("CORS trusts any website with credentials", "CORS mempercayai situs mana pun beserta kredensialnya"),
        T("The server mirrors a foreign Origin and allows credentials. Any site a logged-in user visits can read their data here.",
          "Server memantulkan Origin asing dan mengizinkan kredensial. Situs apa pun yang dibuka pengguna yang sedang login bisa membaca datanya di sini."),
        T("Compare Origin with a fixed list of trusted sites.", "Cocokkan Origin dengan daftar tetap situs tepercaya."),
        942, f"{MDN}/HTTP/Guides/CORS",
    ),
    "cors-null": Entry(
        MEDIUM,
        T('CORS trusts the origin "null"', 'CORS mempercayai origin "null"'),
        T("Sandboxed frames of any site have this origin.", "Frame sandbox milik situs mana pun punya origin ini."),
        T('Never allow "null" together with credentials.', 'Jangan izinkan "null" bersama kredensial.'),
        942, f"{MDN}/HTTP/Guides/CORS",
    ),
    "trace-enabled": Entry(
        LOW,
        T("TRACE method enabled", "Metode TRACE aktif"),
        T("The server echoes request headers, including ones added by proxies.", "Server memantulkan header request, termasuk yang ditambahkan proxy."),
        T("Turn TRACE off (Apache: TraceEnable off).", "Matikan TRACE (Apache: TraceEnable off)."),
        200,
    ),
    "mixed-content": Entry(
        LOW,
        T("Secure page loads {count} insecure resources", "Halaman aman memuat {count} sumber tidak aman"),
        T("Parts loaded over HTTP can be changed on the way.", "Bagian yang dimuat lewat HTTP bisa diubah di tengah jalan."),
        T("Load everything over HTTPS.", "Muat semuanya lewat HTTPS."),
        319, f"{MDN}/Security/Mixed_content",
    ),
    "sri-missing": Entry(
        INFO,
        T("{count} third-party scripts without integrity check", "{count} skrip pihak ketiga tanpa cek integritas"),
        T("If {hosts} is compromised, its code runs on this site.", "Bila {hosts} dibobol, kodenya ikut berjalan di situs ini."),
        T("Add integrity attributes or host the files yourself.", "Tambahkan atribut integrity atau simpan berkasnya sendiri."),
        353, f"{MDN}/Security/Subresource_Integrity",
    ),
    "security-txt": Entry(
        INFO,
        T("No security.txt", "Tidak ada security.txt"),
        T("Researchers do not know where to report a problem.", "Peneliti tidak tahu ke mana harus melaporkan masalah."),
        T("Publish /.well-known/security.txt with a contact.", "Terbitkan /.well-known/security.txt berisi kontak."),
        0, "https://securitytxt.org/",
    ),
    # ---- content --------------------------------------------------------------
    "login-plain": Entry(
        HIGH,
        T("Password form without encryption", "Formulir kata sandi tanpa enkripsi"),
        T("Passwords entered here travel in clear text.", "Kata sandi yang diisi di sini terkirim sebagai teks polos."),
        T("Serve the form and its target over HTTPS.", "Layani formulir dan tujuannya lewat HTTPS."),
        319,
    ),
    "directory-listing": Entry(
        MEDIUM,
        T("Directory listing", "Daftar isi direktori terbuka"),
        T("The server shows every file in this folder.", "Server menampilkan semua berkas di folder ini."),
        T("Turn listings off (nginx: autoindex off; Apache: Options -Indexes).", "Matikan daftar isi (nginx: autoindex off; Apache: Options -Indexes)."),
        548,
    ),
    "error-leak": Entry(
        MEDIUM,
        T("Error page reveals internals ({kind})", "Halaman error membocorkan bagian dalam ({kind})"),
        T("Paths, queries or stack traces help an attacker to understand the application.", "Path, query, atau stack trace membantu penyerang memahami aplikasi."),
        T("Show a generic page and log details on the server.", "Tampilkan halaman umum dan catat detailnya di server."),
        209, f"{OWASP}/Error_Handling_Cheat_Sheet.html",
    ),
    "internal-address": Entry(
        LOW,
        T("Internal address disclosed: {value}", "Alamat internal bocor: {value}"),
        T("It shows how the network behind the site is built.", "Ini memperlihatkan susunan jaringan di belakang situs."),
        T("Remove internal addresses from public pages and scripts.", "Hapus alamat internal dari halaman dan skrip publik."),
        200,
    ),
    "secret": Entry(
        HIGH,
        T("{name} exposed", "{name} terekspos"),
        T("A credential is readable for everyone who opens this file. The value is masked here; it was not tried out.",
          "Kredensial ini bisa dibaca siapa pun yang membuka berkasnya. Nilainya disamarkan di sini dan tidak dicoba."),
        T("Revoke it now, then move it to the server side. Removing it from the page is not enough.", "Cabut sekarang, lalu pindahkan ke sisi server. Menghapusnya dari halaman saja tidak cukup."),
        798, f"{OWASP}/Secrets_Management_Cheat_Sheet.html",
    ),
    "public-key": Entry(
        INFO,
        T("{name} in the page", "{name} ada di halaman"),
        T("This key is meant to be public, but must be restricted by domain, app or quota.", "Kunci ini memang untuk publik, tetapi harus dibatasi menurut domain, aplikasi, atau kuota."),
        T("Check its restrictions in the provider's console.", "Periksa pembatasannya di konsol penyedia."),
        0,
    ),
    "source-map": Entry(
        LOW,
        T("Source map exposes the original code ({count} files)", "Source map membuka kode asli ({count} berkas)"),
        T("Readable sources with comments and folder names are public.", "Kode yang mudah dibaca, lengkap dengan komentar dan nama folder, terbuka untuk publik."),
        T("Do not deploy .map files, or restrict them.", "Jangan ikut sertakan berkas .map, atau batasi aksesnya."),
        540,
    ),
    "library-old": Entry(
        MEDIUM,
        T("{library} {version} has known weaknesses", "{library} {version} punya kelemahan yang sudah diketahui"),
        T("{issue} Fixed in {fixed}. Whether it can be used here depends on how the page uses the library.",
          "{issue} Diperbaiki di {fixed}. Bisa tidaknya dimanfaatkan tergantung cara halaman memakai pustaka ini."),
        T("Update to the current version.", "Perbarui ke versi terbaru."),
        1395,
    ),
    "robots-hint": Entry(
        INFO,
        T("robots.txt points at sensitive paths", "robots.txt menunjuk path sensitif"),
        T("The file tells search engines, and everyone else, where not to look.", "Berkas ini memberi tahu mesin pencari, dan semua orang, di mana tidak boleh melihat."),
        T("Protect these paths with a login; robots.txt is not access control.", "Lindungi path itu dengan login; robots.txt bukan kontrol akses."),
        200,
    ),
    "redirect-param": Entry(
        INFO,
        T("Parameter {name} takes an address", "Parameter {name} menerima alamat"),
        T("Parameters like this are a common place for open redirects and server-side requests. Not tested.",
          "Parameter seperti ini sering menjadi tempat open redirect dan server-side request. Belum diuji."),
        T("Accept only addresses from a fixed list.", "Terima hanya alamat dari daftar tetap."),
        601, f"{OWASP}/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    ),
    "exposed-git": Entry(
        HIGH,
        T("Version control folder is public ({kind})", "Folder version control terbuka ({kind})"),
        T("The complete source code and its history can be rebuilt from it, often including passwords.", "Seluruh kode sumber dan riwayatnya bisa disusun ulang dari sini, sering kali berikut kata sandi."),
        T("Block access to the folder and rotate every secret that was ever committed.", "Blokir akses ke folder itu dan ganti semua rahasia yang pernah di-commit."),
        527,
    ),
    "exposed-env": Entry(
        CRITICAL,
        T("Environment file with credentials is public", "Berkas environment berisi kredensial terbuka"),
        T("Files like this usually hold database passwords and API keys. Found keys: {keys}.", "Berkas seperti ini biasanya berisi kata sandi database dan API key. Kunci yang ditemukan: {keys}."),
        T("Remove it from the web root and rotate all credentials in it.", "Pindahkan dari web root dan ganti semua kredensial di dalamnya."),
        538,
    ),
    "exposed-config": Entry(
        HIGH,
        T("Configuration file is public", "Berkas konfigurasi terbuka"),
        T("It describes how the application is set up and may contain credentials.", "Berkas ini menjelaskan pengaturan aplikasi dan mungkin berisi kredensial."),
        T("Move it out of the web root.", "Pindahkan ke luar web root."),
        538,
    ),
    "exposed-backup": Entry(
        HIGH,
        T("Backup file is public ({size})", "Berkas cadangan terbuka ({size})"),
        T("Backups contain source code or data that the site itself never shows.", "Cadangan berisi kode sumber atau data yang tidak pernah ditampilkan situs."),
        T("Delete it from the web root and store backups elsewhere.", "Hapus dari web root dan simpan cadangan di tempat lain."),
        530,
    ),
    "exposed-database": Entry(
        CRITICAL,
        T("Database dump is public ({size})", "Dump database terbuka ({size})"),
        T("The data can be downloaded by anyone.", "Datanya bisa diunduh siapa pun."),
        T("Delete it, check the access log and treat the data as leaked.", "Hapus, periksa log akses, dan anggap datanya sudah bocor."),
        530,
    ),
    "exposed-key": Entry(
        CRITICAL,
        T("Private key is public", "Kunci privat terbuka"),
        T("Whoever has it can log in or impersonate the server.", "Siapa pun yang memilikinya bisa masuk atau menyamar sebagai server."),
        T("Replace the key and revoke certificates that use it.", "Ganti kunci dan cabut sertifikat yang memakainya."),
        321,
    ),
    "exposed-debug": Entry(
        HIGH,
        T("Debug interface is public ({name})", "Antarmuka debug terbuka ({name})"),
        T("Debug tools show configuration and requests, and some of them run code.", "Alat debug menampilkan konfigurasi dan request, bahkan ada yang bisa menjalankan kode."),
        T("Turn debug mode off in production.", "Matikan mode debug di produksi."),
        215,
    ),
    "exposed-info": Entry(
        MEDIUM,
        T("{name} is public", "{name} terbuka"),
        T("It reveals versions, paths, clients or internal state.", "Halaman ini membuka versi, path, klien, atau keadaan internal."),
        T("Restrict it to administrators.", "Batasi hanya untuk administrator."),
        200,
    ),
    "exposed-log": Entry(
        MEDIUM,
        T("Log file is public ({size})", "Berkas log terbuka ({size})"),
        T("Logs contain addresses, errors and sometimes session tokens.", "Log berisi alamat, error, dan kadang token sesi."),
        T("Move logs out of the web root.", "Pindahkan log ke luar web root."),
        532,
    ),
    "exposed-file": Entry(
        LOW,
        T("Internal file is public: {name}", "Berkas internal terbuka: {name}"),
        T("It is harmless on its own but tells an attacker more about the project.", "Tidak berbahaya sendirian, tetapi memberi penyerang informasi tentang proyek."),
        T("Remove files that visitors do not need.", "Hapus berkas yang tidak diperlukan pengunjung."),
        538,
    ),
    "admin-panel": Entry(
        INFO,
        T("Administration page reachable: {name}", "Halaman administrasi bisa dijangkau: {name}"),
        T("Everyone can try passwords here.", "Siapa pun bisa mencoba kata sandi di sini."),
        T("Limit it by address or VPN and require a second factor.", "Batasi menurut alamat atau VPN dan wajibkan faktor kedua."),
        284,
    ),
    # ---- API ------------------------------------------------------------------
    "api-docs": Entry(
        INFO,
        T("API description is public ({count} operations)", "Deskripsi API terbuka ({count} operasi)"),
        T("Useful for developers, and a complete list of targets for everyone else.", "Berguna bagi pengembang, sekaligus daftar sasaran lengkap bagi yang lain."),
        T("Publish it on purpose or not at all, and check that every operation needs authorisation.", "Terbitkan hanya bila disengaja, dan pastikan tiap operasi butuh otorisasi."),
        200,
    ),
    "graphql-introspection": Entry(
        LOW,
        T("GraphQL introspection enabled ({count} types)", "Introspeksi GraphQL aktif ({count} tipe)"),
        T("The complete schema, including unused and internal fields, can be read.", "Seluruh skema, termasuk field internal dan yang tidak terpakai, bisa dibaca."),
        T("Turn introspection off in production.", "Matikan introspeksi di produksi."),
        200, f"{OWASP}/GraphQL_Cheat_Sheet.html",
    ),
    "bucket-public": Entry(
        HIGH,
        T("Storage bucket can be listed ({provider})", "Isi bucket penyimpanan bisa dilihat ({provider})"),
        T("The names of all stored files are public, and often the files too.", "Nama semua berkas tersimpan terbuka, sering kali berkasnya juga."),
        T("Block public access in the bucket settings.", "Blokir akses publik di pengaturan bucket."),
        284,
    ),
    # ---- network ----------------------------------------------------------------
    "port-database": Entry(
        HIGH,
        T("{service} is reachable on port {port}", "{service} bisa dijangkau di port {port}"),
        T("Databases belong behind a firewall. Every weak password or new flaw becomes an entry.", "Database seharusnya di balik firewall. Setiap kata sandi lemah atau celah baru menjadi pintu masuk."),
        T("Bind it to an internal address and block the port.", "Ikat ke alamat internal dan blokir port-nya."),
        284,
    ),
    "port-noauth": Entry(
        CRITICAL,
        T("{service} on port {port} answers without a password", "{service} di port {port} menjawab tanpa kata sandi"),
        T("The service replied to a harmless greeting without asking who we are. Data can be read or changed by anyone.",
          "Layanan membalas sapaan biasa tanpa menanyakan identitas. Data bisa dibaca atau diubah siapa pun."),
        T("Require authentication and block the port from outside.", "Wajibkan autentikasi dan blokir port dari luar."),
        306,
    ),
    "port-remote": Entry(
        MEDIUM,
        T("Remote access {service} is reachable on port {port}", "Akses jarak jauh {service} bisa dijangkau di port {port}"),
        T("Remote desktops and consoles are attacked around the clock.", "Remote desktop dan konsol diserang sepanjang waktu."),
        T("Put it behind a VPN.", "Letakkan di balik VPN."),
        284,
    ),
    "port-plain": Entry(
        LOW,
        T("{service} on port {port} sends passwords in clear text", "{service} di port {port} mengirim kata sandi sebagai teks polos"),
        T("The protocol has no encryption of its own.", "Protokol ini tidak punya enkripsi sendiri."),
        T("Switch to the encrypted variant (SFTP, SSH, IMAPS...).", "Ganti ke varian terenkripsi (SFTP, SSH, IMAPS...)."),
        319,
    ),
    "port-smb": Entry(
        HIGH,
        T("File sharing (SMB) is reachable from outside", "Berbagi berkas (SMB) bisa dijangkau dari luar"),
        T("SMB has a long history of remote attacks and never belongs on the internet.", "SMB punya riwayat panjang serangan jarak jauh dan tidak pernah layak dibuka ke internet."),
        T("Block ports 139 and 445 at the border.", "Blokir port 139 dan 445 di perbatasan jaringan."),
        284,
    ),
    "known-cves": Entry(
        MEDIUM,
        T("Shodan lists {count} known CVEs for this address", "Shodan mencatat {count} CVE untuk alamat ini"),
        T("Derived from version numbers and not verified. Distributions often fix flaws without changing the version.",
          "Disimpulkan dari nomor versi dan belum diverifikasi. Distribusi sering menambal celah tanpa mengubah versi."),
        T("Check the listed CVEs against the installed packages and update.", "Cocokkan CVE tersebut dengan paket terpasang lalu perbarui."),
        1395, "https://nvd.nist.gov/",
    ),
    "upnp-public": Entry(
        MEDIUM,
        T("UPnP answers from outside", "UPnP menjawab dari luar"),
        T("UPnP is meant for the local network. From outside it helps to open ports and to amplify attacks.", "UPnP untuk jaringan lokal. Dari luar, ia membantu membuka port dan memperkuat serangan."),
        T("Turn UPnP off on the outside interface.", "Matikan UPnP di antarmuka luar."),
        284,
    ),
    "snmp-public": Entry(
        HIGH,
        T('SNMP answers to the community "public"', 'SNMP menjawab community "public"'),
        T("Device names, interfaces and processes can be read.", "Nama perangkat, antarmuka, dan proses bisa dibaca."),
        T("Use SNMPv3 or block port 161.", "Pakai SNMPv3 atau blokir port 161."),
        284,
    ),
    # ---- WiFi --------------------------------------------------------------------
    "wifi-open": Entry(
        HIGH,
        T("Open network", "Jaringan terbuka"),
        T("Traffic is not encrypted and everyone in range can read along.", "Lalu lintas tidak dienkripsi dan siapa pun dalam jangkauan bisa ikut membaca."),
        T("Use WPA3, or WPA2 with a long passphrase. For guests: Enhanced Open (OWE).", "Pakai WPA3, atau WPA2 dengan kata sandi panjang. Untuk tamu: Enhanced Open (OWE)."),
        311,
    ),
    "wifi-wep": Entry(
        CRITICAL,
        T("WEP encryption", "Enkripsi WEP"),
        T("WEP has been broken since 2001 and falls within minutes.", "WEP sudah jebol sejak 2001 dan runtuh dalam hitungan menit."),
        T("Switch to WPA2 or WPA3. Replace devices that only support WEP.", "Ganti ke WPA2 atau WPA3. Ganti perangkat yang hanya mendukung WEP."),
        327,
    ),
    "wifi-wpa1": Entry(
        MEDIUM,
        T("Outdated WPA/TKIP allowed", "WPA/TKIP usang masih diizinkan"),
        T("TKIP is deprecated and weakens the network for all devices.", "TKIP sudah tidak dianjurkan dan melemahkan jaringan bagi semua perangkat."),
        T("Allow only WPA2-AES (CCMP) or WPA3.", "Izinkan hanya WPA2-AES (CCMP) atau WPA3."),
        327,
    ),
    "wifi-wps": Entry(
        MEDIUM,
        T("WPS is enabled", "WPS aktif"),
        T("The eight-digit WPS PIN can be guessed on many routers, which reveals the passphrase.", "PIN WPS delapan digit bisa ditebak di banyak router, dan itu membuka kata sandinya."),
        T("Turn WPS off in the router settings.", "Matikan WPS di pengaturan router."),
        307,
    ),
    "wifi-no-pmf": Entry(
        LOW,
        T("Management frames are not protected", "Frame manajemen tidak dilindungi"),
        T("Devices can be disconnected by forged frames.", "Perangkat bisa diputus dengan frame palsu."),
        T("Enable PMF (802.11w), which WPA3 always uses.", "Aktifkan PMF (802.11w), yang selalu dipakai WPA3."),
        345,
    ),
    "wifi-twin": Entry(
        HIGH,
        T("Two networks share a name but not their security", "Dua jaringan bernama sama dengan keamanan berbeda"),
        T("{ssid} is announced as {a} and as {b}. That can be a second router with other settings, or an impostor.",
          "{ssid} diumumkan sebagai {a} dan {b}. Bisa jadi router kedua dengan pengaturan lain, bisa juga peniru."),
        T("Compare the listed BSSIDs with your own access points.", "Cocokkan BSSID yang tercantum dengan access point milik Anda."),
        290,
    ),
    "wifi-default": Entry(
        INFO,
        T("Default network name", "Nama jaringan bawaan pabrik"),
        T("The name reveals the provider or router model, and often that the default passphrase is still in use.", "Nama ini membuka penyedia atau model router, dan sering berarti kata sandi bawaan masih dipakai."),
        T("Choose your own name and passphrase.", "Pilih nama dan kata sandi sendiri."),
        1392,
    ),
    "wifi-crowded": Entry(
        INFO,
        T("Channel {channel} is crowded ({count} networks)", "Kanal {channel} padat ({count} jaringan)"),
        T("Networks on the same or overlapping channels slow each other down.", "Jaringan di kanal yang sama atau bertumpuk saling memperlambat."),
        T("Move to channel {better}.", "Pindah ke kanal {better}."),
    ),
    # ---- people and files ----------------------------------------------------------
    "email-breach": Entry(
        HIGH,
        T("Address appears in {count} data breaches", "Alamat muncul di {count} kebocoran data"),
        T("Passwords used at that time must be considered known: {names}.", "Kata sandi yang dipakai saat itu harus dianggap sudah diketahui: {names}."),
        T("Change reused passwords and turn on two-factor login.", "Ganti kata sandi yang dipakai ulang dan aktifkan login dua faktor."),
        0, "https://haveibeenpwned.com/",
    ),
    "email-disposable": Entry(
        INFO,
        T("Disposable mail provider", "Penyedia email sekali pakai"),
        T("Mailboxes at {domain} are temporary and often public.", "Kotak surat di {domain} bersifat sementara dan sering terbuka untuk umum."),
        T("Do not send anything confidential to this address.", "Jangan kirim hal rahasia ke alamat ini."),
    ),
    "meta-location": Entry(
        MEDIUM,
        T("File contains a location ({place})", "Berkas berisi lokasi ({place})"),
        T("The coordinates show where the picture was taken.", "Koordinatnya menunjukkan tempat foto diambil."),
        T("Strip metadata before publishing.", "Hapus metadata sebelum dipublikasikan."),
        1230,
    ),
    "meta-person": Entry(
        LOW,
        T("File names a person or computer: {names}", "Berkas menyebut orang atau komputer: {names}"),
        T("Author fields often equal login names.", "Kolom penulis sering sama dengan nama login."),
        T("Strip metadata before publishing.", "Hapus metadata sebelum dipublikasikan."),
        1230,
    ),
}  # fmt: skip


class _Safe(dict[str, object]):
    def __missing__(self, key: str) -> str:
        return f"{{{key}}}"


def describe(f: Finding) -> tuple[str, str, str]:
    """(title, description, fix) of a finding in the current language."""
    entry = CATALOGUE.get(f.id)
    if entry is None:  # written by a plugin or a newer version
        return f.id, str(f.vars.get("about", "")), str(f.vars.get("fix", ""))
    values = _Safe(f.vars)
    return str(entry.title).format_map(values), str(entry.about).format_map(values), str(entry.fix).format_map(values)
