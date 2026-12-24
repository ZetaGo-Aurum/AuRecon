# वेबसाइटें

`aurecon example.com` हर वह हिस्सा चलाता है जो गहराई के अनुरूप हो। आप केवल एक हिस्सा भी चला सकते हैं।

| कमांड | क्या मिलता है |
|---|---|
| `aurecon subs example.com` | प्रमाणपत्र लॉग, सार्वजनिक डेटाबेस और अनुमान से सबडोमेन; उनमें से कौन चालू हैं |
| `aurecon dns example.com` | रिकॉर्ड, मेल सुरक्षा (SPF, DMARC, DKIM), खुले ज़ोन ट्रांसफ़र |
| `aurecon whois example.com` | रजिस्ट्रार, तारीखें, मालिक, होस्टिंग |
| `aurecon ports example.com` | खुले पोर्ट और वहाँ क्या जवाब देता है |
| `aurecon probe example.com` | किन होस्ट पर वेब सर्वर चलता है |
| `aurecon tech example.com` | सॉफ़्टवेयर और संस्करण |
| `aurecon tls example.com` | प्रमाणपत्र, प्रोटोकॉल संस्करण, कमज़ोर सिफ़र |
| `aurecon headers example.com` | सुरक्षा हेडर, कुकी, CORS |
| `aurecon crawl example.com` | पेज, फ़ॉर्म, पैरामीटर, संपर्क |
| `aurecon js example.com` | स्क्रिप्ट में एंडपॉइंट, कुंजियाँ, सोर्स मैप और पुरानी लाइब्रेरी |
| `aurecon dirs example.com` | छिपी फ़ाइलें, बैकअप, रिपॉज़िटरी, एडमिन पेज |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST और कौन से एंडपॉइंट जवाब देते हैं |
| `aurecon docs example.com` | दस्तावेज़ों और फ़ोटो में छिपे लेखक, सॉफ़्टवेयर और जगहें |
| `aurecon archive example.com` | वेब आर्काइव से पुराने पते |
| `aurecon shots example.com` | हर साइट की तस्वीर (Chrome, Chromium या Edge चाहिए) |
| `aurecon dork example.com` | सर्च इंजन के लिंक, जिन्हें आप खुद खोलते हैं |

## लॉगिन के पीछे

AuRecon को अपने ब्राउज़र का सत्र दें:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

कुकी, टोकन और कुंजियाँ केवल उसी होस्ट को जाती हैं जिसका नाम आप देते हैं, और बिना एन्क्रिप्शन वाले HTTP पर तभी जब आप खुद `http://` लिखें। दूसरे हेडर, जैसे `X-Bug-Bounty` जो कुछ प्रोग्राम माँगते हैं, दायरे के हर होस्ट को जाते हैं।

जो लिंक “लॉग आउट” या “हटाएँ” जैसे दिखते हैं, उन्हें वह वैसे भी नहीं छूता।

## भीतर रहना, या आगे जाना

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

लक्ष्य के अपने डोमेन से बाहर की हर चीज़ सूची में आती है पर उस पर जाया नहीं जाता, जब तक आप उसे शामिल न करें।

`--exclude` में होस्ट (उनके नीचे की हर चीज़ के साथ), पथ और `10.0.0.0/28` जैसे नेटवर्क दिए जा सकते हैं। जो नाम निजी नेटवर्क में ले जाते हैं, वे भी केवल सूची में आते हैं: आपकी जगह से वे आपके अपने राउटर हो सकते हैं। अंदर से स्कैन कर रहे हों तो उन्हें `--include` से जोड़ें।

## धीमा या तेज़

```
aurecon example.com --rps 5            # प्रति सेकंड अधिकतम 5 अनुरोध
aurecon example.com -c 80 --timeout 5  # एक साथ 80, 5 सेकंड का इंतज़ार
aurecon example.com --max-time 600     # 10 मिनट बाद रुकें, परिणाम रखें
```

जब कोई साइट “बहुत अधिक अनुरोध” कहती है, तो AuRecon अपने आप धीमा हो जाता है।

## और गहरा

```
aurecon data fetch                     # एक बार: बड़ी शब्द सूचियाँ, लगभग 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` और `--depth` तय करते हैं कि क्रॉलर कितना पढ़ता है। `--only`, `--also` और `--skip` नाम से मॉड्यूल
चुनते हैं; `aurecon modules` उनकी सूची देता है।

## कई लक्ष्य

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
