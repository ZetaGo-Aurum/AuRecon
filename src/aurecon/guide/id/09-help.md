# Bila ada masalah

`aurecon doctor` menemukan sebagian besar penyebabnya sendiri. Sisanya:

**Perintahnya tidak ditemukan.** Buka terminal baru setelah memasang. Kalau tetap tidak
bisa, folder perintahnya belum ada di PATH: `~/.local/bin` di Linux dan macOS,
`%LOCALAPPDATA%\Programs\AuRecon` di Windows.

**“Engine native: tidak ada”.** AuRecon lalu bekerja dengan pengganti dalam Python:
hasilnya sama, hanya lebih lambat. Paket sudah membawa mesinnya; dari kode sumber, bangun
dengan `cargo build --release` di `engine/`.

**Port atau nama yang ditemukan sangat sedikit.** Sebagian jaringan, terutama jaringan
seluler dan kantor, membuang lalu lintas seperti ini. Coba jaringan lain, atau kurangi
lajunya: `--rps 20`. `aurecon doctor` memberi tahu bila DNS disaring; AuRecon lalu bertanya
lewat HTTPS.

**Situs menjawab 403 atau 429 untuk semuanya.** Situs itu melindungi diri dari alat
otomatis. Perlambat dengan `--rps 2`, atau minta pemiliknya mengizinkan alamat Anda. AuRecon
tidak menyamar.

**Pemindaian terlalu lama.** `s` di layar interaktif melewati satu modul, Ctrl+C mengakhiri
pemindaian dan menyimpan hasilnya. Batasi sejak awal dengan `--max-time 900` atau
`-p quick`.

**WiFi tidak menampilkan apa pun.** Lihat `aurecon guide other`: kebanyakan sistem meminta
lokasi aktif atau hak administrator.

**SYN scan tidak bisa.** Butuh root atau satu izin untuk mesinnya; `aurecon doctor`
menampilkan perintahnya. Tanpa itu AuRecon membuka koneksi biasa, dan port yang ditemukan
sama.

**Huruf atau warna aneh.** Pakai huruf yang punya karakter kotak, atau `--no-color`. Konsol
Windows lama bisa dipakai, Windows Terminal lebih bagus.

**Kesalahan sertifikat di balik proxy kantor.** Arahkan `SSL_CERT_FILE` ke berkas
sertifikat kantor Anda.

## Memperbarui dan menghapus

| Dipasang dengan | Perbarui | Hapus |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | jalankan lagi | jalankan dengan `--uninstall` (`-Uninstall`) |

Pemindaian dan pengaturan Anda tetap ada. `aurecon config path` menunjukkan tempatnya.

## Melaporkan kesalahan

https://github.com/ZetaGo-Aurum/AuRecon/issues, sertakan keluaran `aurecon doctor`. Hapus
nama target yang tidak boleh diketahui orang lain.
