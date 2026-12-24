# Menerbitkan AuRecon

[English](PUBLISHING.md)

Satu tombol menerbitkan sebuah rilis: rilis GitHub, repositori paket untuk apt, Termux, pacman, dnf,
dan zypper, image container, Scoop, dan Homebrew. Halaman ini untuk pemegang kuncinya.

## Sekali saja: penyiapan

Semuanya bisa dilakukan lewat browser, juga dari ponsel.

1. **Bawa kodenya ke `main`.** Pemasang, Homebrew, dan tombol rilis membaca dari sana.

2. **Nyalakan Pages.** Repositori → Settings → Pages → Build and deployment → Source:
   **GitHub Actions**. Repositori paketnya akan berada di `https://zetago-aurum.github.io/AuRecon/`.

3. **Buat kunci tanda tangan**, supaya tidak ada yang bisa menyelipkan paket palsu. Di Linux,
   macOS, atau Termux mana pun (`pkg install gnupg`):

   ```sh
   gpg --batch --passphrase '' --quick-gen-key "AuRecon packages" rsa4096 sign never
   gpg --armor --export-secret-keys "AuRecon packages" > aurecon-signing-key.asc
   ```

   Lalu Settings → Secrets and variables → Actions → New repository secret. Nama:
   `APT_GPG_PRIVATE_KEY`; isi: seluruh teks `aurecon-signing-key.asc`.

   Simpan berkas itu di tempat aman yang tidak terhubung ke internet, dan jangan di tempat lain.
   Siapa pun yang memegangnya bisa menerbitkan paket atas nama Anda. Kalau hilang, setiap pengguna
   harus mempercayai kunci baru secara manual.

   Tanpa secret itu rilis tetap jalan. Repositorinya jadi tidak bertanda tangan, dan pemasang akan
   memberitahukannya. Kuncinya boleh menyusul di rilis mana pun: yang sudah memasang tetap menerima
   pembaruan, dan tanda tangannya diperiksa sejak `install.sh` dijalankan lagi.

4. **Buka jalur laporan kerentanan yang privat**: Settings → Advanced Security → Private
   vulnerability reporting → Enable. [SECURITY.md](../SECURITY.md) mengarahkan orang ke sana.

5. **Tekan tombolnya** (bagian berikut).

6. **Periksa image container** sesudah rilis pertama: profil Anda → Packages → aurecon. Kalau di
   sana tertulis *Private*, orang lain tidak bisa mengunduhnya: Package settings → Change visibility.

7. **PyPI, kalau mau `pip install aurecon`.** Di sana tidak perlu persetujuan siapa pun, jadi perintah
   itu jalan di mana pun ada Python, tanpa pemasang kita lebih dulu; di Termux sesudah `pkg install
   python`. Buat akun di [pypi.org](https://pypi.org/account/register/) dan nyalakan login dua
   langkahnya. Lalu di [Publishing](https://pypi.org/manage/account/publishing/) tambahkan *pending
   publisher* untuk GitHub:

   | Kolom | Isi |
   |---|---|
   | PyPI Project Name | `aurecon` |
   | Owner | `ZetaGo-Aurum` |
   | Repository name | `AuRecon` |
   | Workflow name | `pypi.yml` |
   | Environment name | `pypi` |

   Setelah itu **Actions → PyPI → Run workflow** mengirim rilis terbaru ke sana. Tidak perlu kata
   sandi atau token, dan rilis berikutnya menyusul sendiri. Namanya baru menjadi milik Anda sesudah
   unggahan pertama itu.

## Setiap rilis

```sh
python scripts/version.py 1.1.0      # menaikkannya di semua berkas; tidak perlu untuk rilis pertama
```

Tulis yang baru di bawah `## 1.1.0 (tanggal)` dalam `CHANGELOG.md`, lalu bawa keduanya ke `main`.
Setelah itu:

**Actions → Release → Run workflow → main.**

Alur ini menjalankan semua pemeriksaan di Linux dan Windows, membuat tiap paket satu kali,
memasangnya di selusin sistem, dan baru kemudian menerbitkan berkas yang sama:

| Tempat | Cara orang mendapatkannya |
|---|---|
| Rilis GitHub dengan tag `v1.1.0` | `install.sh`, `install.ps1`, atau manual; `SHA256SUMS` ada di sebelahnya |
| Pages: `apt/`, `termux/`, `arch/`, `rpm/` | `apt install aurecon`, `pkg install aurecon`, `pacman -S aurecon`, `dnf install aurecon` |
| Pages: `aurecon.json` | `scoop install …/aurecon.json` |
| `Formula/aurecon.rb` di `main` | `brew install zetago-aurum/aurecon/aurecon` |
| `ghcr.io/zetago-aurum/aurecon` | `docker run`, untuk x86-64 dan ARM |
| PyPI, sesudah langkah 7 | `pip install aurecon`, `pipx install aurecon` |

Bila satu pemeriksaan gagal, tidak ada yang diterbitkan. Perbaiki, lalu tekan tombolnya lagi. Versi
yang sudah terbit tidak pernah diganti: naikkan nomornya.

Halaman rilis mencantumkan github-actions sebagai penerbitnya. Supaya nama Anda yang tercantum,
simpan dulu sebuah draf sebelum menekan tombol: Releases → Draft a new release → Tag `v1.1.0` → Save
draft. Alur ini lalu mengisinya dengan paket dan teksnya, dan menerbitkannya.

GitHub sering kehabisan mesin Mac, jadi rilis tidak menunggunya. Pemeriksaan di macOS berjalan setiap
kali ada commit masuk: lihat alur CI terakhir di `main` sebelum menekan tombol. Kalau di sana sebuah
pekerjaan macOS *cancelled*, tidak ada Mac yang kosong dalam lima belas menit; buka alurnya dan pilih
Re-run failed jobs.

Langkah terakhir, **Installs**, lalu mendatangi alamat publiknya seperti orang lain dan memasang
AuRecon lewat apt, pkg, pacman, dnf, zypper, Homebrew, Scoop, pipx, Docker, dan kedua skrip. **Actions
→ Installs → Run workflow** mengulanginya kapan saja, misalnya saat ada yang melaporkan masalah. Kalau
alurnya merah hanya karena sebuah Mac *cancelled* di langkah ini, rilisnya tetap sudah terbit.

## Secara manual

```sh
packaging/engine.sh build/engines              # butuh zig, cargo-zigbuild, dan NDK untuk Android
python packaging/build.py deb termux pacman rpm portable windows wheels
python packaging/build.py repos --site https://example.org/aurecon --sign "AuRecon packages"
```

`dist/` lalu berisi paket-paketnya dan `public/` sebuah folder untuk server web apa pun. Sumber yang
sama menghasilkan bita yang sama. Untuk mencobanya, sajikan folder itu dengan `python -m http.server`
dan beri tahu pemasang alamatnya: `AURECON_SITE=http://… sh install.sh`.

## Masuk ke koleksi resmi tiap sistem

Dengan repositori di atas, `apt install AuRecon` jalan setelah satu baris penyiapan. Supaya baris
itu tidak perlu lagi, sistemnya harus mengadopsi AuRecon. Keputusannya di tangan mereka, butuh
waktu, dan biasanya proyeknya harus sudah dipakai banyak orang.

| Koleksi | Jalan masuk | Yang perlu diketahui |
|---|---|---|
| **Kali** | [Permintaan alat baru](https://www.kali.org/docs/tools/submitting-tools/), dengan teks di bawah | Harus sudah ada rilis, bukan hanya repositori |
| **Debian**, lalu Ubuntu dan Mint | [Bug ITP](https://www.debian.org/devel/wnpp/), lalu sponsor lewat [mentors.debian.net](https://mentors.debian.net/) | Debian ingin paket `python3-…` miliknya sendiri, bukan pustaka bawaan |
| **Termux**, utama | Tidak mungkin | [Kebijakannya](https://github.com/termux/termux-packages/blob/master/CONTRIBUTING.md) tidak menerima alat pentest dan OSINT |
| **Termux User Repository** | Sebuah `build.sh` untuk [TUR](https://github.com/termux-user-repository/tur) | Punya bagian khusus untuk alat seperti ini, `tur-hacking` |
| **Arch (AUR)** | Akun di aur.archlinux.org, lalu push `packaging/aur/PKGBUILD` beserta `.SRCINFO` | Langsung milik Anda, tanpa persetujuan |
| **Homebrew**, core | Pull request ke homebrew-core | [Paling sedikit](https://docs.brew.sh/Package-Acceptance-Policy) 225 bintang, 90 fork, atau 90 watcher bila diajukan pembuatnya; 75 / 30 / 30 bila diajukan orang lain |
| **winget** | Belum bisa | [Menerima](https://github.com/microsoft/winget-pkgs) pemasang MSIX, MSI, dan EXE; AuRecon berupa folder di dalam zip |

Untuk AUR:

```sh
git clone ssh://aur@aur.archlinux.org/aurecon.git && cd aurecon
cp ../AuRecon/packaging/aur/PKGBUILD .
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO && git commit -m "aurecon 1.1.0" && git push
```

Untuk Kali, teks yang siap ditempel ada di [versi Inggrisnya](PUBLISHING.md#into-the-collections-of-the-systems),
karena laporannya memang harus dalam bahasa Inggris.

## Bila ada yang salah

- **Rilis yang buruk**: hapus di Releases beserta tag-nya, naikkan versinya, lalu rilis lagi.
  `apt upgrade` hanya membawa orang maju, tidak pernah mundur.
- **Kuncinya jatuh ke tangan orang lain**: hapus secret-nya, buat kunci baru, rilis lagi, dan
  sebutkan di catatan rilis. Pengguna menjalankan pemasang sekali lagi untuk mempercayai kunci baru.
- **Tugas Pages ditolak**: Settings → Environments → github-pages harus mengizinkan `main`.
