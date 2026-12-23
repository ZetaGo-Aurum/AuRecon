# WiFi, jaringan, orang, dan berkas

## WiFi

```
aurecon wifi
aurecon wifi --ssid "Jaringan saya"
```

Mendaftar jaringan di sekitar Anda beserta sinyal, kanal, pembuat, dan perlindungannya,
serta memperingatkan soal jaringan terbuka, WEP, WPA, WPS, dan kanal yang padat. AuRecon
hanya mendengarkan. Ia tidak masuk ke jaringan, tidak memutus siapa pun, dan tidak
menangkap kata sandi.

- **Linux**: jalankan dengan `sudo` untuk scan baru; tanpa itu yang tampil adalah scan terakhir sistem.
- **Windows**: memakai scan bawaan sistem. Lokasi harus aktif.
- **macOS**: nama jaringan tersembunyi sampai terminal Anda diberi akses lokasi.
- **Android**: `pkg install termux-api`, ditambah aplikasi Termux:API dari F-Droid, dengan
  lokasi aktif. iPhone tidak mengizinkan aplikasi apa pun memindai WiFi.

## Jaringan Anda sendiri

```
aurecon lan
```

Menampilkan antarmuka, gateway, dan perangkat yang berbagi jaringan dengan Anda, beserta
pembuat, nama, dan port terbukanya. Izin ditanyakan setiap kali, karena jaringan hari ini
belum tentu milik Anda.

## Alamat dan operator

```
aurecon 8.8.8.8            # pemilik, lokasi, port terbuka, situs
aurecon 192.168.1.0/24     # host hidup dalam satu rentang
aurecon AS15169            # jaringan dan tetangga sebuah operator
aurecon 3c:5a:b4:01:02:03  # pembuat perangkat
```

## Nomor telepon

```
aurecon +6281234567890
aurecon phone 0812-3456-7890
```

Memberi tahu negara, wilayah, operator, jenis saluran, dan zona waktu, serta menyediakan
tautan untuk pencarian manual. Untuk nomor tanpa kode negara, atur dulu
`aurecon config set region ID`.

Nomor tidak mengungkap pemiliknya atau lokasi ponselnya. Alat yang menjanjikan lokasi
langsung hanya dari nomor tidak berkata jujur.

## Alamat email

```
aurecon nama@example.com
```

Memeriksa apakah domainnya menerima surat dan seberapa terlindung dari pemalsuan, apakah
alamatnya sekali pakai, profil publik apa saja yang dimiliki, dan di kebocoran mana saja
alamat itu muncul. Yang ditampilkan hanya nama kebocorannya, tidak pernah isinya.

## Nama pengguna

```
aurecon @username
```

Mencari profil publik dengan nama ini di 90 situs. Nama yang sama belum tentu orang yang
sama.

## Berkas

```
aurecon foto.jpg
```

Memperlihatkan yang tersembunyi di foto, PDF, berkas office, arsip, dan program: penulis,
kamera, lokasi, perangkat lunak, alamat, kunci. Berkasnya tidak meninggalkan mesin Anda.
