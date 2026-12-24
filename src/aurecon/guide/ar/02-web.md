# مواقع الويب

يشغّل `aurecon example.com` كل جزء يناسب العمق. ويمكنك أيضًا تشغيل جزء واحد وحده.

| الأمر | يجد |
|---|---|
| `aurecon subs example.com` | النطاقات الفرعية من سجلات الشهادات وقواعد البيانات العامة والتخمين، وأيها يعمل |
| `aurecon dns example.com` | السجلات وحماية البريد (SPF وDMARC وDKIM) ونقل المنطقة المفتوح |
| `aurecon whois example.com` | المسجِّل والتواريخ والمالك والاستضافة |
| `aurecon ports example.com` | المنافذ المفتوحة وما يجيب عليها |
| `aurecon probe example.com` | المضيفون الذين يشغّلون خادم ويب |
| `aurecon tech example.com` | البرمجيات وإصداراتها |
| `aurecon tls example.com` | الشهادة وإصدارات البروتوكول والتشفير الضعيف |
| `aurecon headers example.com` | ترويسات الأمان وملفات تعريف الارتباط وCORS |
| `aurecon crawl example.com` | الصفحات والنماذج والمعاملات وجهات الاتصال |
| `aurecon js example.com` | نقاط النهاية والمفاتيح وخرائط المصدر والمكتبات القديمة في النصوص البرمجية |
| `aurecon dirs example.com` | الملفات المخفية والنسخ الاحتياطية والمستودعات وصفحات الإدارة |
| `aurecon api example.com` | OpenAPI وGraphQL وOData وWordPress REST ونقاط النهاية التي تجيب |
| `aurecon docs example.com` | المؤلفون والبرمجيات والأماكن المخفية في المستندات والصور |
| `aurecon archive example.com` | العناوين القديمة من أرشيفات الويب |
| `aurecon shots example.com` | صورة لكل موقع (يحتاج إلى Chrome أو Chromium أو Edge) |
| `aurecon dork example.com` | روابط لمحركات البحث تفتحها بنفسك |

## خلف تسجيل الدخول

أعطِ AuRecon جلسة متصفحك:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

ملفات تعريف الارتباط والرموز والمفاتيح تذهب إلى المضيف الذي تسميه وحده، ولا تُرسَل عبر HTTP غير المشفّر إلا إذا كتبت `http://` بنفسك. أما الترويسات الأخرى، مثل `X-Bug-Bounty` التي تطلبها بعض البرامج، فتذهب إلى كل مضيف ضمن النطاق.

الروابط التي تبدو كأنها «تسجيل الخروج» أو «حذف» لا يلمسها في كل الأحوال.

## البقاء في الداخل أو الذهاب أبعد

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

كل ما هو خارج نطاق الهدف يُذكر في القائمة ولا يُزار أبدًا، إلا إذا أضفته أنت.

يقبل `--exclude` المضيفين مع كل ما يقع تحتهم، والمسارات، والشبكات مثل `10.0.0.0/28`. والأسماء التي تقود إلى شبكة خاصة تُذكر ولا تُزار أيضًا: فقد تعني من مكانك جهاز التوجيه الخاص بك. إن كنت تفحص من الداخل فأضفها بالخيار `--include`.

## أبطأ أو أسرع

```
aurecon example.com --rps 5            # بحد أقصى 5 طلبات في الثانية
aurecon example.com -c 80 --timeout 5  # 80 معًا، وانتظار 5 ثوانٍ
aurecon example.com --max-time 600     # توقف بعد 10 دقائق مع حفظ النتيجة
```

عندما يجيب موقع بأن «الطلبات كثيرة جدًا» يبطئ AuRecon من تلقاء نفسه.

## أعمق

```
aurecon data fetch                     # مرة واحدة: قوائم الكلمات الكبيرة، نحو 5 ميغابايت
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

يحدد `--pages` و`--depth` مقدار ما يقرؤه الزاحف. ويختار `--only` و`--also` و`--skip` الوحدات
بأسمائها، ويسردها `aurecon modules`.

## أهداف كثيرة

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
