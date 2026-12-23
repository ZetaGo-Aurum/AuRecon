# Modul buatan sendiri

Satu modul adalah satu berkas Python. Letaknya di folder `plugins` di sebelah riwayat
(`aurecon modules` menyebutkan tempatnya) dan langsung ikut pada pemakaian berikutnya, baik
di terminal, layar interaktif, maupun antarmuka web.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt", "robots.txt"),
    T("Folders the owner would rather not see in a search engine", "Folder yang tidak ingin tampil di mesin pencari"),
    kinds=("web",),            # untuk situs
    contact=Contact.LIGHT,     # PASSIVE, LIGHT, atau ACTIVE (meminta izin)
    needs=("probe",),          # modul yang menemukan situsnya
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(jenis, nilai, induk, **fakta)` menaruh sesuatu di pohon: `site`, `url`, `form`,
  `param`, `endpoint`, `email`, `document`, atau jenis buatan sendiri.
- `ctx.find(id, aset, "bukti")` melaporkan masalah. Masalah yang belum dikenal AuRecon
  diberi teksnya dulu:
  `CATALOGUE["id-saya"] = Entry(Severity.LOW, T("title", "judul"), T("why", "alasan"), T("fix", "solusi"))`
- `ctx.each(jenis, *modul)` memberikan sesuatu begitu ditemukan, sampai modul-modul itu
  selesai. `ctx.result.of(jenis)` memberikan yang sudah ada; supaya mulai setelah modul lain
  selesai, tambahkan `after=("crawl",)`.
- `ctx.http`, `ctx.dns`, dan `ctx.engine` mengikuti batas, proxy, dan cakupan pemindaian.
- `ctx.key("github")` membaca API key, `ctx.log("info", "…")` menulis ke jurnal.

Coba sendirian dengan `aurecon example.com --only robots`. Plugin yang salah tidak
menghentikan AuRecon; `aurecon doctor` menunjukkan kesalahannya.

Plugin berjalan dengan hak Anda, seperti program lain. Pasang hanya yang sudah Anda baca.

## Sebagai pustaka

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
