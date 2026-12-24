# रिपोर्ट, इतिहास और स्क्रिप्ट

## रिपोर्ट

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # आख़िरी स्कैन की
aurecon report 3f9a -o report.html --open
```

| एक्सटेंशन | किसके लिए |
|---|---|
| `.html` | लोग: पेड़, नक्शे और फ़िल्टर वाली एक ही फ़ाइल, किसी भी ब्राउज़र में, ऑफ़लाइन भी खुलती है |
| `.md`, `.txt` | नोट, इश्यू, मेल |
| `.csv` | स्प्रेडशीट |
| `.sarif` | GitHub कोड स्कैनिंग और डेवलपर के दूसरे उपकरण |
| `.json`, `.jsonl` | प्रोग्राम |

कई लक्ष्य हों तो कई फ़ाइलें बनती हैं: `report-example.com.html` आदि।

## पीछे मुड़कर देखना

```
aurecon scans                # सभी स्कैन
aurecon scans example.com
aurecon show                 # आख़िरी वाला
aurecon show 3f9a --all      # पूरा पेड़; नंबर की शुरुआत काफ़ी है
aurecon show -k endpoint     # केवल एक तरह की चीज़
aurecon diff                 # पिछले स्कैन के बाद क्या बदला
aurecon scans --delete 3f9a
```

## दूसरे उपकरणों के लिए मान

`--print` हर पंक्ति में एक मान लिखता है और कुछ नहीं:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` का मतलब है वे साइटें जिन्होंने जवाब दिया। `--json` हर घटना को होते ही भेजता है, हर पंक्ति में एक JSON
ऑब्जेक्ट।

## पाइपलाइन में

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` कहता है कि आपको लक्ष्य की जाँच की अनुमति है, इसलिए कुछ नहीं पूछा जाता। एग्ज़िट कोड ये हैं:

| कोड | मतलब |
|---|---|
| 0 | पूरा हुआ |
| 1 | विफल |
| 2 | कमांड का गलत उपयोग, या सूची में कुछ ऐसा जो लक्ष्य नहीं है; बाकी का स्कैन फिर भी होता है |
| 3 | `--fail-on` जितना गंभीर या उससे गंभीर निष्कर्ष |
| 130 | Ctrl+C से रोका गया; तब तक जो मिला वह सुरक्षित है |
