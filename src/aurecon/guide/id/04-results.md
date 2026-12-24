# Laporan, riwayat, dan skrip

## Laporan

```
aurecon example.com -o laporan.html -o data.json
aurecon report -o laporan.md            # dari pemindaian terakhir
aurecon report 3f9a -o laporan.html --open
```

| Akhiran | Untuk |
|---|---|
| `.html` | Orang: satu berkas berisi pohon, peta, dan penyaring; terbuka di browser apa pun tanpa internet |
| `.md`, `.txt` | Catatan, issue, surat |
| `.csv` | Lembar kerja |
| `.sarif` | GitHub code scanning dan alat pengembang lain |
| `.json`, `.jsonl` | Program |

Beberapa target menghasilkan beberapa berkas: `laporan-example.com.html` dan seterusnya.

## Melihat kembali

```
aurecon scans                # semua pemindaian
aurecon scans example.com
aurecon show                 # yang terakhir
aurecon show 3f9a --all      # pohon lengkap; awal nomornya sudah cukup
aurecon show -k endpoint     # satu jenis saja
aurecon diff                 # yang berubah sejak pemindaian sebelumnya
aurecon scans --delete 3f9a
```

## Nilai untuk alat lain

`--print` menulis satu nilai per baris tanpa tambahan apa pun:

```
aurecon subs example.com --print subdomain > nama.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` berarti situs yang menjawab. `--json` mengalirkan tiap kejadian saat terjadi, satu
objek JSON per baris.

## Di dalam pipeline

```
aurecon https://staging.example.com -y -q --fail-on high -o hasil.sarif
```

`-y` menyatakan Anda boleh menguji target itu, jadi tidak ada pertanyaan. Kode keluarnya:

| Kode | Arti |
|---|---|
| 0 | selesai |
| 1 | gagal |
| 2 | pemakaian perintah salah, atau ada isi daftar yang bukan target; sisanya tetap dipindai |
| 3 | ada temuan setingkat `--fail-on` atau lebih parah |
| 130 | dihentikan dengan Ctrl+C; yang sudah ditemukan tetap disimpan |
