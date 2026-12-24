# التقارير والسجل والنصوص البرمجية

## التقارير

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # من آخر فحص
aurecon report 3f9a -o report.html --open
```

| الامتداد | لأجل |
|---|---|
| `.html` | الناس: ملف واحد فيه شجرة وخريطة ومرشحات، يُفتح في أي متصفح ودون اتصال |
| `.md`, `.txt` | الملاحظات والمهام والبريد |
| `.csv` | جداول البيانات |
| `.sarif` | فحص الشيفرة في GitHub وأدوات المطورين الأخرى |
| `.json`, `.jsonl` | البرامج |

عدة أهداف تعني عدة ملفات: `report-example.com.html` وهكذا.

## النظر إلى الوراء

```
aurecon scans                # كل الفحوص
aurecon scans example.com
aurecon show                 # آخر فحص
aurecon show 3f9a --all      # الشجرة كاملة؛ وتكفي بداية الرقم
aurecon show -k endpoint     # نوع واحد فقط
aurecon diff                 # ما الذي تغيّر منذ الفحص السابق
aurecon scans --delete 3f9a
```

## قيم لأدوات أخرى

يكتب `--print` قيمة واحدة في كل سطر ولا شيء غيرها:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

تعني `live` المواقع التي أجابت. ويبث `--json` كل حدث فور وقوعه، كائن JSON واحد في كل سطر.

## في خط الأنابيب

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

يقول `-y` إن لديك إذنًا باختبار الهدف، فلا يُطرح أي سؤال. رموز الخروج هي:

| الرمز | المعنى |
|---|---|
| 0 | تم |
| 1 | فشل |
| 2 | استخدام خاطئ للأمر، أو في القائمة شيء ليس هدفًا؛ ويُفحص الباقي مع ذلك |
| 3 | ملاحظة بخطورة `--fail-on` أو أشد |
| 130 | أُوقف باستخدام Ctrl+C؛ وما وُجد حتى ذلك الحين محفوظ |
