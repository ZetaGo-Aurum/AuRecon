# आपके अपने मॉड्यूल

मॉड्यूल एक ही Python फ़ाइल है। वह इतिहास के पास `plugins` फ़ोल्डर में रहती है (`aurecon modules` जगह बताता है) और अगली
बार शुरू होने पर टर्मिनल, इंटरैक्टिव स्क्रीन और वेब इंटरफ़ेस, तीनों में मौजूद होती है।

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # साइटों के लिए
    contact=Contact.LIGHT,     # PASSIVE, LIGHT या ACTIVE (अनुमति माँगता है)
    needs=("probe",),          # साइटें खोजने वाला मॉड्यूल
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(kind, value, parent, **facts)` पेड़ में कुछ जोड़ता है: `site`, `url`, `form`, `param`, `endpoint`,
  `email`, `document`, या आपका अपना प्रकार।
- `ctx.find(id, asset, "evidence")` समस्या बताता है। जिसे AuRecon नहीं जानता, उसे पहले उसका पाठ मिलता है:
  `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(kind, *modules)` चीज़ें मिलते ही देता है, जब तक ये मॉड्यूल पूरे न हों। `ctx.result.of(kind)` वह देता है जो
  पहले से है; केवल दूसरे मॉड्यूल के बाद शुरू करने के लिए `after=("crawl",)` जोड़ें।
- `ctx.http`, `ctx.dns` और `ctx.engine` स्कैन की सीमाओं, प्रॉक्सी और दायरे का पालन करते हैं।
- `ctx.key("github")` कुंजी पढ़ता है, `ctx.log("info", "…")` लॉग में लिखता है।

इसे अकेले `aurecon example.com --only robots` से आज़माएँ। गलती वाला प्लगइन AuRecon को नहीं रोकता; `aurecon doctor`
दिखाता है कि उसमें क्या गलत है।

प्लगइन हर प्रोग्राम की तरह आपके अधिकारों से चलता है। केवल वही इंस्टॉल करें जिसे आपने पढ़ा हो।

## लाइब्रेरी के रूप में

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
