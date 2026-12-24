# Pengaturan dan API key

```
aurecon config                          # semua pengaturan dan artinya
aurecon config set language id          # satu dari dua belas, atau auto: ikut sistem
aurecon config set scan.profile quick   # kedalaman bila tidak disebutkan
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # letak berkasnya
```

Proxy boleh HTTP atau SOCKS5, seperti Tor (`socks5://127.0.0.1:9050`) atau `ssh -D`. Proxy
membawa permintaan web dan TLS; DNS dan pemindaian port keluar langsung, jadi proxy saja
tidak menyembunyikan Anda.

Semua pengaturan juga bisa datang dari environment, praktis untuk container:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

Untuk sekali jalan dalam bahasa lain: `aurecon --lang fr example.com`. Bahasa Arab dan
Hindi paling baik dilihat di antarmuka web, karena banyak terminal tidak bisa menyambung
hurufnya.

## API key

AuRecon tidak butuh key. Dengan salah satu key berikut hasilnya lebih banyak:

| Key | Menambah | Gratis |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Subdomain | umumnya, dengan batas |
| `keys.urlscan` | Lebih banyak halaman arsip dan subdomain | ya |
| `keys.hibp` | Daftar kebocoran email yang lebih lengkap | tidak |
| `keys.numverify` | Pendapat kedua soal nomor telepon | ya, dengan batas |

```
aurecon config set hibp
```

Key lalu ditanyakan tanpa ditampilkan, jadi tidak tercatat di riwayat shell. Key disimpan
di berkas pengaturan yang hanya bisa dibaca oleh Anda, dan tidak pernah muncul di laporan.

## Daftar kata

`aurecon data fetch` mengunduh daftar besar untuk `deep`. Daftar sendiri juga bisa:
`--names BERKAS` untuk subdomain, `--paths BERKAS` untuk berkas dan folder, satu per baris.

## Pelengkapan dengan Tab

Paket yang terpasang sudah membawanya. Kalau belum:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## Apakah semuanya lengkap?

```
aurecon doctor
```

Perintah ini memeriksa mesin, WiFi, DNS, terminal, browser, dan pengaturan, lalu memberi
tahu cara menutup tiap kekurangan.
