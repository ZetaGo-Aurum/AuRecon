# Situs web

`aurecon example.com` menjalankan semua bagian yang sesuai kedalamannya. Tiap bagian juga
bisa dijalankan sendiri.

| Perintah | Yang dicari |
|---|---|
| `aurecon subs example.com` | Subdomain dari log sertifikat, basis data publik, dan tebakan; mana yang hidup |
| `aurecon dns example.com` | Record, perlindungan email (SPF, DMARC, DKIM), zone transfer terbuka |
| `aurecon whois example.com` | Registrar, tanggal, pemilik, hosting |
| `aurecon ports example.com` | Port terbuka dan layanan di baliknya |
| `aurecon probe example.com` | Host mana yang punya server web |
| `aurecon tech example.com` | Perangkat lunak dan versinya |
| `aurecon tls example.com` | Sertifikat, versi protokol, cipher lemah |
| `aurecon headers example.com` | Header keamanan, cookie, CORS |
| `aurecon crawl example.com` | Halaman, formulir, parameter, kontak |
| `aurecon js example.com` | Endpoint, kunci, source map, dan pustaka usang di skrip |
| `aurecon dirs example.com` | Berkas tersembunyi, cadangan, repositori, halaman admin |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, REST WordPress, dan endpoint yang menjawab |
| `aurecon docs example.com` | Penulis, perangkat lunak, dan lokasi yang tersembunyi di dokumen dan foto |
| `aurecon archive example.com` | Alamat lama dari arsip web |
| `aurecon shots example.com` | Gambar tiap situs (butuh Chrome, Chromium, atau Edge) |
| `aurecon dork example.com` | Tautan mesin pencari untuk Anda buka sendiri |

## Di balik login

Berikan sesi browser Anda:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookie, token, dan kunci hanya dikirim ke host yang Anda sebut, dan lewat HTTP biasa hanya
bila Anda sendiri menulis `http://`. Header lain, misalnya `X-Bug-Bounty` yang diminta
sebagian program, dikirim ke semua host dalam cakupan.

Tautan yang tampak seperti “keluar” atau “hapus” memang tidak pernah disentuh.

## Tetap di dalam, atau lebih luas

```
aurecon example.com --include example.net --exclude toko.example.com --exclude '/arsip/*'
```

Semua yang berada di luar domain target hanya dicatat, tidak dikunjungi, kecuali Anda
memasukkannya.

`--exclude` menerima host beserta semua di bawahnya, path, dan jaringan seperti
`10.0.0.0/28`. Nama yang mengarah ke jaringan privat juga hanya dicatat: dari tempat Anda,
itu bisa berarti router Anda sendiri. Bila Anda memindai dari dalam, tambahkan dengan
`--include`.

## Lebih pelan atau lebih cepat

```
aurecon example.com --rps 5            # paling banyak 5 permintaan per detik
aurecon example.com -c 80 --timeout 5  # 80 sekaligus, sabar 5 detik
aurecon example.com --max-time 600     # berhenti setelah 10 menit, hasil disimpan
```

Bila situs menjawab “terlalu banyak permintaan”, AuRecon melambat dengan sendirinya.

## Lebih dalam

```
aurecon data fetch                     # sekali saja: daftar kata besar, sekitar 5 MB
aurecon example.com -p deep
aurecon example.com --names nama-saya.txt --paths path-saya.txt --ext php,bak
```

`--pages` dan `--depth` mengatur seberapa banyak yang dibaca crawler. `--only`, `--also`,
dan `--skip` memilih modul menurut namanya; daftarnya ada di `aurecon modules`.

## Banyak target

```
aurecon probe satu.example dua.example
cat situs.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
