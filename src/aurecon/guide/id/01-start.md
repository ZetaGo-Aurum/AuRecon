# Mulai di sini

AuRecon mencari tahu apa saja yang diperlihatkan sebuah target kepada dunia, sampai ke
akarnya, lalu menjelaskan artinya bagi keamanan.

## Pemindaian pertama

Program ini membawa situs latihan yang penuh kesalahan. Situs itu berjalan di mesin Anda
sendiri, jadi bebas dicoba:

```
aurecon demo
```

Biarkan berjalan, buka terminal kedua, lalu pindai alamat yang ditampilkan. Kalau sudah
siap memindai situs Anda sendiri:

```
aurecon example.com
```

Jenis target tidak perlu disebutkan. AuRecon mengenali situs, alamat IP, rentang jaringan,
nomor AS, nomor telepon, alamat email, @username, alamat perangkat, atau berkas.

## Seberapa dalam

Kedalaman diukur dengan karat. Makin murni emasnya, makin dalam galiannya.

| Kedalaman | Karat | Yang terjadi |
|---|---|---|
| `passive` | 10K | Hanya DNS dan sumber publik. Server target tidak melihat apa pun. |
| `quick` | 14K | Kunjungan biasa: halaman depan dan crawl singkat. |
| `standard` | 18K | Menambah port, berkas tersembunyi, dan tebakan subdomain. |
| `deep` | 24K | Semua port, daftar penuh, folder di dalam folder. Bisa berjam-jam. |

```
aurecon example.com -p deep -o laporan.html
```

`standard` dan `deep` mengirim banyak permintaan. Itu hanya boleh dengan izin pemiliknya,
jadi AuRecon bertanya sekali untuk tiap target. Bila Anda menjawab tidak, pemindaian tetap
sebatas kunjungan biasa.

## Membaca hasilnya

- **Temuan** tampil lebih dulu, yang terburuk di atas, lengkap dengan letak dan cara
  memperbaikinya. Tambahkan `--details` untuk penjelasan lengkap.
- **Struktur** menampilkan target sebagai pohon: domain, situs, folder, halaman, parameter.
- **Nilai** mulai dari 100 dan berkurang untuk tiap jenis masalah.

Semua pemindaian disimpan. `aurecon show` membuka yang terakhir, dan
`aurecon report -o laporan.html` mengubahnya menjadi laporan.

## Dalam bahasa Anda

AuRecon mulai dalam bahasa Inggris dan menguasai dua belas bahasa. Pilih sekali saja:

```
aurecon config set language id
```

| | | | |
|---|---|---|---|
| `en` English | `ar` العربية | `de` Deutsch | `es` Español |
| `fr` Français | `hi` हिन्दी | `id` Bahasa Indonesia | `ja` 日本語 |
| `ko` 한국어 | `pt` Português | `ru` Русский | `zh` 中文 |

`auto` mengikuti sistem Anda. Pilihan yang sama ada di `F2` pada layar interaktif dan di
Pengaturan pada antarmuka web.

## Tiga cara memakai

- `aurecon` membuka layar interaktif.
- `aurecon serve` membuka antarmuka web di browser.
- `aurecon TARGET` jalan di terminal apa pun dan di dalam skrip.

`aurecon --help` mendaftar semua perintah, `aurecon guide` semua bab panduan ini.
