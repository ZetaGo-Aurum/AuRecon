# Izin dan privasi

## Yang boleh dipindai

Sistem milik Anda sendiri, dan sistem yang pemiliknya mengizinkan, sebaiknya tertulis: apa,
kapan, dan sekeras apa. Memindai tanpa izin adalah tindak pidana di banyak negara; di
Indonesia lihat KUHP (UU 1/2023) Pasal 332, yang sejak 2 Januari 2026 menggantikan UU ITE
Pasal 30. Program bug bounty yang terbuka juga merupakan izin, selama aturannya diikuti.

Undang-undang mana, dan pasal berapa? AuRecon membawa daftar 139 undang-undang dan
perjanjian dari 102 negara di semua benua, masing-masing dengan tautan ke teksnya:

```
aurecon laws                 # negara Anda, menurut region di pengaturan
aurecon laws japan           # sebuah negara, atau benua seperti europe
aurecon laws world           # perjanjian dan aturan antarnegara
aurecon laws research        # yang melindungi pelapor kelemahan beriktikad baik
```

Daftar ini bukan nasihat hukum. Undang-undang berubah; tanyakan kepada ahli hukum bila
taruhannya besar.

AuRecon membantu Anda tetap di dalam batas:

- `passive` dan `quick` tidak melakukan apa pun di luar yang dilakukan pengunjung biasa
  atau permintaan DNS.
- Selebihnya selalu bertanya dulu, lalu mencatat jawaban Anda beserta tanggalnya di
  `permissions.jsonl`, di sebelah riwayat.
- Ia menyebut namanya di tiap permintaan (`AuRecon/1.0.1`), mematuhi robots.txt saat
  crawling, dan melambat ketika situs kewalahan.
- Ia melihat dan melaporkan. Ia tidak membobol: tidak menebak kata sandi, tidak menjalankan
  exploit, tidak mengganggu WiFi, tidak mengakali perlindungan.

Bila menemukan sesuatu di sistem orang lain, beri tahu pemiliknya, dan hanya pemiliknya.
Banyak situs mencantumkan alamat yang tepat di `/.well-known/security.txt`; AuRecon
menampilkannya.

## Yang keluar dari mesin Anda

Target Anda memang harus dicari di suatu tempat. Layanan berikut mengetahui yang Anda
tanyakan:

| Anda memindai | Yang diketahui layanan |
|---|---|
| situs | namanya: certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | alamat IP-nya: Shodan InternetDB, ipwho.is, rdap.org, Team Cymru (DNS) |
| | nama dan versi pustaka skrip, tanpa nama situsnya: osv.dev |
| jaringan atau nomor AS | jaringan atau nomor itu: rdap.org, RIPEstat, PeeringDB |
| alamat email | alamatnya: Gravatar dan Have I Been Pwned atau XposedOrNot (sebagai pertanyaan tentangnya), keys.openpgp.org |
| nama pengguna | namanya: 90 situs yang diperiksa |
| nomor telepon | tidak ada, kecuali Anda memasang key Numverify |
| berkas, WiFi, jaringan Anda | tidak ada |
| apa pun, bila jaringan Anda memblokir atau membelokkan DNS | nama-namanya: Cloudflare, atau Google atau Quad9 (DNS lewat HTTPS, lihat `network.doh`) |

Layanan yang key-nya Anda pasang ikut ditanya. `--skip` melewati modul yang tidak
diinginkan, misalnya `--skip subs,history,intel`. AuRecon sendiri tidak mengumpulkan apa
pun: tidak ada statistik, akun, atau pemeriksaan pembaruan.

## Yang tetap di mesin Anda

Pemindaian, pengaturan, dan catatan izin, yang hanya bisa dibaca oleh Anda. Lihat dengan
`aurecon config path` dan `aurecon scans`; hapus dengan `aurecon scans --delete ID`. Kata
sandi dan kunci yang ditemukan disamarkan di hasil, kecuali Anda mematikannya dengan
`aurecon config set mask_secrets false`.

Data pribadi di dalam laporan, seperti nama dan alamat, tetaplah data pribadi. Simpan yang
perlu, bagikan hanya kepada yang memerlukannya, dan hapus sisanya.
