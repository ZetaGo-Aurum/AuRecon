<div align="center">

<img src="src/aurecon/web/static/icon.svg" width="92" alt="">

# AuRecon

**Pengintaian yang dimurnikan menjadi emas.** Au untuk emas, Recon untuk pengintaian.<br>
Memetakan target sampai ke akarnya: web, jaringan, WiFi, nomor telepon, email, nama pengguna, dan berkas.

[English](README.md) · [Pasang](#pasang) · [Panduan](src/aurecon/guide/id/01-start.md) · [Lisensi](#lisensi)

<img src="docs/img/tui.png" width="860" alt="Layar interaktif: pohon situs di kanan, modul di kiri">

</div>

## Pasang

Cukup satu perintah, juga di sistem yang baru saja dipasang. Ubuntu, Debian, Kali, Mint, Raspberry Pi
OS, dan Alpine:

```sh
wget -qO- https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/install.sh | sh
```

Android (Termux), Arch, Manjaro, Fedora, openSUSE, dan macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/install.sh | sh
```

Windows, di PowerShell:

```powershell
irm https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/install.ps1 | iex
```

Di Linux dan Termux, perintah ini menambahkan sumber paket ke sistem Anda lalu memasang AuRecon dari
sana. Setelah itu AuRecon sama seperti paket lain, dan pembaruannya datang bersama yang lain:

| Sistem | Yang bisa dipakai setelah itu |
|---|---|
| Debian, Ubuntu, Kali, Mint, Raspberry Pi OS | `sudo apt install aurecon` |
| Android (Termux) | `pkg install aurecon` |
| Arch, Manjaro, EndeavourOS | `sudo pacman -S aurecon` |
| Fedora, openSUSE | `sudo dnf install aurecon`, `sudo zypper install aurecon` |

Yang berikut tidak perlu pemasang lebih dulu:

| Sistem | Perintah |
|---|---|
| Homebrew | `brew tap zetago-aurum/aurecon https://github.com/ZetaGo-Aurum/AuRecon && brew install zetago-aurum/aurecon/aurecon` |
| Scoop | `scoop install https://zetago-aurum.github.io/AuRecon/aurecon.json` |
| Docker | `docker run -it --rm ghcr.io/zetago-aurum/aurecon` |
| Python 3.10 atau lebih baru | `pipx install git+https://github.com/ZetaGo-Aurum/AuRecon` |

`AuRecon` dengan huruf besar juga bisa, baik sebagai nama paket maupun sebagai perintah. Semua
langkah manualnya ada di [zetago-aurum.github.io/AuRecon](https://zetago-aurum.github.io/AuRecon/).
Untuk menghapusnya, jalankan pemasang dengan `--uninstall`.

## Pakai

```sh
aurecon                               # layar interaktif
aurecon example.com                   # pindai situs; bertanya dulu sebelum pengujian aktif
aurecon example.com -p deep -o laporan.html
aurecon serve                         # antarmuka web di browser
aurecon demo                          # situs latihan penuh kesalahan, di mesin Anda sendiri
```

Jenis targetnya dikenali sendiri:

```sh
aurecon 203.0.113.7                   # alamat IP       aurecon 192.168.1.0/24    # jaringan
aurecon AS15169                       # operator        aurecon +6281234567890    # nomor telepon
aurecon nama@example.com              # email           aurecon @username         # nama pengguna
aurecon foto.jpg                      # berkas          aurecon wifi              # WiFi di sekitar
```

Kedalaman diukur dengan karat. Makin murni emasnya, makin dalam galiannya:

| | Kedalaman | Yang terjadi |
|---|---|---|
| **10K** | `passive` | Hanya DNS dan sumber publik. Target tidak melihat apa pun. |
| **14K** | `quick` | Kunjungan biasa: halaman depan, crawl singkat. |
| **18K** | `standard` | Menambah port, berkas tersembunyi, dan tebakan subdomain. |
| **24K** | `deep` | Semua 65.535 port, daftar 100.000 kata, folder di dalam folder. |

Panduannya sudah ada di dalam program: `aurecon guide`, atau `F1` di layar interaktif.

## Dalam bahasa Anda

AuRecon mulai dalam bahasa Inggris. `aurecon config set language id` mengubahnya untuk seterusnya;
bisa juga lewat `F2` di layar interaktif atau Pengaturan di antarmuka web.

English · العربية · Deutsch · Español · Français · हिन्दी · Bahasa Indonesia · 日本語 · 한국어 ·
Português · Русский · 中文

Layar, temuan, laporan, dan seluruh panduan sudah diterjemahkan.

## Yang ditemukan

- **Domain**: subdomain dari 14 sumber dan dari tebakan, semua record DNS, SPF, DMARC, DKIM, DNSSEC,
  zone transfer, nama menggantung yang bisa diambil alih, pendaftaran, hosting, pemilik jaringan.
- **Server**: port TCP dan UDP yang terbuka, layanan dan versinya, kelemahan yang diketahui dari Shodan
  InternetDB, sertifikat, versi protokol dan cipher lemah, CDN dan firewall.
- **Struktur**: semua halaman, folder, formulir, parameter, skrip, dan dokumen, juga dari robots.txt,
  sitemap, arsip web, dan source map; berkas tersembunyi, cadangan, repositori, halaman admin.
- **API**: endpoint di dalam JavaScript, OpenAPI, GraphQL, OData, REST WordPress, WebSocket.
- **Kesalahan**: kunci yang bocor, pustaka usang dengan kelemahan yang diketahui, CORS, cookie, header
  keamanan, folder terbuka, halaman error. 87 jenis temuan, masing-masing dengan bukti, alasan, dan
  cara memperbaikinya.
- **WiFi dan jaringan**: jaringan di sekitar dan seberapa terlindung, kanal yang padat, perangkat di
  jaringan Anda sendiri dan pembuatnya.
- **Orang dan berkas**: negara dan operator nomor telepon, profil publik sebuah nama pengguna di 90
  situs, kebocoran yang diketahui untuk alamat email, penulis, lokasi, dan perangkat lunak yang
  tersembunyi di foto dan dokumen.

<table><tr>
<td width="68%"><img src="docs/img/web.png" alt="Antarmuka web dengan daftar temuan"></td>
<td><img src="docs/img/phone.png" alt="Pemindaian yang sama di ponsel dengan Termux"></td>
</tr></table>

Laporan tersedia sebagai satu berkas HTML yang bisa dibuka tanpa internet, Markdown, teks, CSV, JSON,
JSON Lines, atau SARIF. `aurecon diff` menunjukkan yang berubah sejak terakhir kali, dan `--print`,
`--json`, serta `--fail-on` membuatnya cocok untuk skrip dan pipeline.

## Cara dibuat

| | |
|---|---|
| **C** (`engine/csrc`) | Yang hanya bisa dilakukan lewat kernel: SYN scan, ping, traceroute, tetangga jaringan, WiFi lewat nl80211 |
| **Rust** (`engine/src`) | Kecepatan, dan penanganan aman untuk data yang bermusuhan: DNS, port, HTTP, TLS, pencarian konten |
| **Python** (`src/aurecon`) | Otaknya: 39 modul, temuan, laporan, antarmuka terminal dan web |

Tanpa mesin native, pengganti dalam Python mengambil alih, jadi AuRecon jalan di mana pun Python
jalan. Modul mulai begitu ada bahan untuknya, dan satu yang gagal tidak menghentikan yang lain. Anda
bisa [menulis modul sendiri](src/aurecon/guide/id/08-plugins.md) dalam sepuluh baris.

Sekitar sembilan puluh proyek publik ditinjau lebih dulu, antara lain subfinder, amass, katana,
feroxbuster, bbot, PhoneInfoga, WhatsMyName, dan Kismet. Yang dipelajari AuRecon dari mereka, dan di
mana ia memilih jalannya sendiri, ada di [docs/RESEARCH.md](docs/RESEARCH.md). Tidak ada kode yang
disalin dari proyek-proyek itu; pustaka dan data yang dipakai tercantum di [NOTICE.md](NOTICE.md).

```sh
git clone https://github.com/ZetaGo-Aurum/AuRecon && cd AuRecon
cargo build --release --manifest-path engine/Cargo.toml   # opsional, mesin native
pip install -e . && aurecon demo --scan
```

Lihat [CONTRIBUTING.md](CONTRIBUTING.md) dan, untuk rilis dan sumber paket,
[docs/PUBLISHING.md](docs/PUBLISHING.md).

## Hanya dengan izin

AuRecon dibuat untuk sistem milik Anda atau yang boleh Anda uji, dan untuk informasi publik yang
dipakai secara sah. Ia bertanya sebelum setiap pengujian aktif dan menyimpan catatan bertanggal dari
jawaban Anda. Ia tidak membobol, tidak menebak kata sandi, tidak mengganggu WiFi, dan tidak mengaku
bisa melacak lokasi ponsel. Apa yang keluar dari mesin Anda, dan kepada siapa, tertulis di
[Izin dan privasi](src/aurecon/guide/id/07-privacy.md).

Memindai milik orang lain tanpa izin adalah tindak pidana di kebanyakan negara; di Indonesia lihat
KUHP (UU 1/2023) Pasal 332, yang sejak 2 Januari 2026 menggantikan UU ITE Pasal 30.
`aurecon laws japan` menyebutkan undang-undang dan pasalnya: daftarnya mencakup 102 negara di semua
benua serta perjanjian antarnegara, seluruhnya 139 rujukan, masing-masing dengan tautan ke teksnya.
Daftar itu juga bisa dibaca sebagai satu halaman, [docs/LAWS.md](docs/LAWS.md). Ini bukan nasihat
hukum.

Menemukan kelemahan di AuRecon sendiri? [SECURITY.md](SECURITY.md) menjelaskan ke mana
melaporkannya.

## Lisensi

Open source dengan [GNU GPL 3.0 atau lebih baru](LICENSE), atau, bagi yang tidak bisa bekerja dengan
GPL, [AuRecon Gold License](LICENSE-GOLD.md) melalui perjanjian tertulis. Anda yang memilih.
Hak cipta © 2026 Aleocrophic.
