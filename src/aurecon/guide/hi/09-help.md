# जब कुछ गलत हो

`aurecon doctor` ज़्यादातर कारण खुद खोज लेता है। बाकी ये हैं:

**कमांड नहीं मिलता।** इंस्टॉल करने के बाद नया टर्मिनल खोलें। अगर इससे काम न बने, तो कमांड वाला फ़ोल्डर आपके PATH में
नहीं है: Linux और macOS पर `~/.local/bin`, Windows पर `%LOCALAPPDATA%\Programs\AuRecon`।

**“नेटिव इंजन: नहीं मिला”।** तब AuRecon Python वाले विकल्प से काम करता है: परिणाम वही, बस धीमे। पैकेज में इंजन साथ आता
है; सोर्स से उसे `engine/` में `cargo build --release` से बनाया जाता है।

**पोर्ट या नाम लगभग नहीं मिलते।** कुछ नेटवर्क, ख़ासकर मोबाइल और कंपनियों के, ऐसा ट्रैफ़िक गिरा देते हैं। दूसरा नेटवर्क आज़माएँ,
या एक साथ कम भेजें: `--rps 20`। DNS छाना जा रहा हो तो `aurecon doctor` बताता है; तब AuRecon HTTPS से पूछता है।

**कोई साइट हर बात पर 403 या 429 देती है।** वह उपकरणों से अपनी रक्षा कर रही है। `--rps 2` से धीमे चलें, या मालिक से अपने
पते को अनुमति देने को कहें। AuRecon अपना भेष नहीं बदलता।

**स्कैन ख़त्म ही नहीं होता।** इंटरैक्टिव स्क्रीन में `s` एक मॉड्यूल छोड़ता है, Ctrl+C स्कैन ख़त्म करके परिणाम रखता है। शुरू से
सीमा लगाने के लिए `--max-time 900` या `-p quick` दें।

**WiFi कुछ नहीं दिखाता।** `aurecon guide other` देखें: ज़्यादातर सिस्टम लोकेशन चालू या एडमिन अधिकार चाहते हैं।

**SYN स्कैन संभव नहीं।** इसे root या इंजन के लिए एक अनुमति चाहिए; `aurecon doctor` कमांड दिखाता है। उसके बिना AuRecon
सामान्य कनेक्शन खोलता है और वही पोर्ट ढूँढ लेता है।

**अजीब अक्षर या रंग।** बॉक्स वाले अक्षरों का फ़ॉन्ट इस्तेमाल करें, या `--no-color`। पुराना Windows कंसोल चलता है, Windows
Terminal बेहतर दिखता है।

**कंपनी के प्रॉक्सी के पीछे प्रमाणपत्र की त्रुटियाँ।** `SSL_CERT_FILE` को अपनी कंपनी की प्रमाणपत्र फ़ाइल पर सेट करें।

## अपडेट करना और हटाना

| किससे इंस्टॉल किया | अपडेट | हटाना |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | फिर से चलाएँ | `--uninstall` (`-Uninstall`) के साथ चलाएँ |

आपके स्कैन और सेटिंग बने रहते हैं। `aurecon config path` दिखाता है कि वे कहाँ हैं।

## गलती की सूचना देना

https://github.com/ZetaGo-Aurum/AuRecon/issues पर, `aurecon doctor` के आउटपुट के साथ। उन लक्ष्यों के नाम हटा दें जो दूसरों
को पता नहीं चलने चाहिए।
