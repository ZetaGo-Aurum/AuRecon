# Layar interaktif dan antarmuka web

## Layar interaktif

```
aurecon
```

Ketik target, pilih kedalaman dalam karat, tekan Enter. Tetikus dan sentuhan juga bisa.

| Tombol | Kegunaan |
|---|---|
| `1` … `5` | Struktur, temuan, semua yang ditemukan, modul, jurnal |
| `/` | Menyaring yang tampil |
| `r` | Menyimpan laporan |
| `a` | Memindai ulang |
| `s` | Melewati modul yang terlalu lama |
| `c` | Berhenti; yang sudah ditemukan disimpan |
| `Esc` | Kembali |
| `F1`, `F2`, `F3` | Panduan, pengaturan, undang-undang |
| `Ctrl+Q` | Keluar |

Tampilannya pas di ponsel yang dipegang tegak maupun di monitor lebar. Ada tiga macam emas:
`aurecon config set theme white-gold` (atau `rose-gold`, `gold`).

## Antarmuka web

```
aurecon serve
```

Buka alamat yang ditampilkan, misalnya `http://127.0.0.1:7979/#token=...`. Tokennya baru
setiap kali dijalankan; tanpa token tidak ada yang bisa masuk. Paling banyak empat
pemindaian berjalan bersamaan, dan browser boleh ditutup sementara itu.

Bawaannya hanya mesin Anda sendiri yang bisa membukanya. Untuk memakainya dari ponsel atau
dari server:

```
aurecon serve --host 0.0.0.0               # semua orang di jaringan bisa membuka halaman masuk
ssh -L 7979:127.0.0.1:7979 server-saya     # lebih baik untuk server: lewat terowongan
```

Di balik proxy HTTPS milik sendiri, sebutkan nama hostnya: `--name recon.example.com`. Isi
`AURECON_TOKEN` (paling sedikit 16 karakter) bila tokennya harus selalu sama.
