# الإعدادات والمفاتيح

```
aurecon config                          # كل الإعدادات ومعانيها
aurecon config set language ja          # واحدة من اثنتي عشرة، أو auto للغة نظامك
aurecon config set scan.profile quick   # العمق عندما لا تذكر واحدًا
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # مكان الملف
```

يمكن أن يعمل الوكيل ببروتوكول HTTP أو SOCKS5، مثل Tor (`socks5://127.0.0.1:9050`) أو `ssh -D`. وهو ينقل طلبات الويب وTLS؛ أما DNS وفحص المنافذ فيخرجان مباشرة، فالوكيل وحده لا يخفيك.

يمكن أن يأتي كل إعداد من متغيرات البيئة أيضًا، وهذا مفيد في الحاويات:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

لتشغيل واحد بلغة أخرى: `aurecon --lang fr example.com`. تظهر العربية والهندية بأفضل شكل في واجهة
الويب، لأن كثيرًا من الطرفيات لا تستطيع وصل حروفهما.

## المفاتيح

لا يحتاج AuRecon إلى أي مفتاح. ومع واحد من هذه يجد أكثر:

| المفتاح | يضيف | مجاني |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | النطاقات الفرعية | غالبًا، بحدود |
| `keys.urlscan` | المزيد من الصفحات المؤرشفة والنطاقات الفرعية | نعم |
| `keys.hibp` | قائمة أكمل بالتسريبات لعنوان بريد إلكتروني | لا |
| `keys.numverify` | رأي ثانٍ في أرقام الهاتف | نعم، بحدود |

```
aurecon config set hibp
```

يُطلب المفتاح عندئذ ولا يُعرض، فلا يبقى في سجل أوامر الطرفية. وهو في ملف الإعدادات الذي لا يقرؤه
غيرك، ولا يظهر في أي تقرير.

## قوائم الكلمات

ينزّل `aurecon data fetch` القوائم الكبيرة الخاصة بالعمق `deep`. وتصلح قوائمك أيضًا:
`--names FILE` للنطاقات الفرعية، و`--paths FILE` للملفات والمجلدات، مدخل واحد في كل سطر.

## الإكمال بمفتاح Tab

تأتي به الحزم المثبّتة. وإلا:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## هل كل شيء موجود؟

```
aurecon doctor
```

يفحص المحرك وWiFi وDNS والطرفية والمتصفح والإعدادات، ويقول ما العمل حيال كل نقص.
