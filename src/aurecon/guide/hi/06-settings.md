# सेटिंग और कुंजियाँ

```
aurecon config                          # सभी सेटिंग और उनका मतलब
aurecon config set language ja          # बारह में से एक, या सिस्टम की भाषा के लिए auto
aurecon config set scan.profile quick   # गहराई, जब आप कोई न बताएँ
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # फ़ाइल कहाँ है
```

प्रॉक्सी HTTP या SOCKS5 की हो सकती है, जैसे Tor (`socks5://127.0.0.1:9050`) या `ssh -D`। उससे वेब अनुरोध और TLS जाते हैं; DNS और पोर्ट स्कैन सीधे बाहर जाते हैं, इसलिए अकेली प्रॉक्सी आपको नहीं छिपाती।

हर सेटिंग एनवायरनमेंट से भी आ सकती है, जो कंटेनर में काम आता है:
`AURECON_SCAN_PROFILE=quick aurecon example.com`।

एक बार के लिए दूसरी भाषा में: `aurecon --lang fr example.com`। अरबी और हिन्दी वेब इंटरफ़ेस में सबसे अच्छी दिखती
हैं, क्योंकि कई टर्मिनल उनके अक्षर जोड़ नहीं पाते।

## कुंजियाँ

AuRecon को किसी कुंजी की ज़रूरत नहीं। इनमें से एक के साथ वह और अधिक खोजता है:

| कुंजी | क्या जोड़ती है | मुफ़्त |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | सबडोमेन | ज़्यादातर, सीमाओं के साथ |
| `keys.urlscan` | और अधिक आर्काइव किए पेज और सबडोमेन | हाँ |
| `keys.hibp` | ईमेल पते के लीक की अधिक पूरी सूची | नहीं |
| `keys.numverify` | फ़ोन नंबरों पर दूसरी राय | हाँ, सीमाओं के साथ |

```
aurecon config set hibp
```

तब कुंजी पूछी जाती है और दिखाई नहीं जाती, इसलिए वह आपके शेल के इतिहास में नहीं रहती। वह सेटिंग फ़ाइल में रहती है,
जिसे केवल आप पढ़ सकते हैं, और किसी रिपोर्ट में नहीं आती।

## शब्द सूचियाँ

`aurecon data fetch` `deep` के लिए बड़ी सूचियाँ डाउनलोड करता है। आपकी अपनी सूचियाँ भी चलती हैं: सबडोमेन के लिए
`--names FILE`, फ़ाइलों और फ़ोल्डरों के लिए `--paths FILE`, हर पंक्ति में एक प्रविष्टि।

## Tab से पूरा करना

इंस्टॉल किए गए पैकेज में यह पहले से होता है। नहीं तो:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## क्या सब कुछ मौजूद है?

```
aurecon doctor
```

यह इंजन, WiFi, DNS, टर्मिनल, ब्राउज़र और सेटिंग जाँचता है, और हर कमी के लिए बताता है कि क्या करना है।
