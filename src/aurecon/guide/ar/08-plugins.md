# وحداتك الخاصة

الوحدة ملف Python واحد. يوضع في المجلد `plugins` بجوار السجل (يذكر `aurecon modules` مكانه)، ويكون
جاهزًا عند التشغيل التالي في الطرفية والشاشة التفاعلية وواجهة الويب على السواء.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # للمواقع
    contact=Contact.LIGHT,     # PASSIVE أو LIGHT أو ACTIVE (يطلب الإذن)
    needs=("probe",),          # الوحدة التي تجد المواقع
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(kind, value, parent, **facts)` يضع شيئًا في الشجرة: `site` أو `url` أو `form` أو `param`
  أو `endpoint` أو `email` أو `document` أو نوعًا خاصًا بك.
- `ctx.find(id, asset, "evidence")` يبلّغ عن مشكلة. والمشكلة التي لا يعرفها AuRecon تأخذ نصها أولًا:
  `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(kind, *modules)` يعطي الأشياء فور العثور عليها حتى تنتهي هذه الوحدات. ويعطي
  `ctx.result.of(kind)` الموجود الآن؛ وللبدء بعد وحدة أخرى فقط أضف `after=("crawl",)`.
- تلتزم `ctx.http` و`ctx.dns` و`ctx.engine` بحدود الفحص ووكيله ونطاقه.
- يقرأ `ctx.key("github")` مفتاحًا، ويكتب `ctx.log("info", "…")` في السجل.

جرّبها وحدها باستخدام `aurecon example.com --only robots`. الإضافة التي فيها خطأ لا توقف AuRecon،
ويعرض `aurecon doctor` ما الخلل فيها.

تعمل الإضافة بصلاحياتك مثل أي برنامج. لا تثبّت إلا ما قرأته.

## كمكتبة

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
