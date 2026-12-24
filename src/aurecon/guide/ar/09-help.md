# عندما يحدث خطأ ما

يجد `aurecon doctor` معظم الأسباب بنفسه. والباقي:

**الأمر غير موجود.** افتح طرفية جديدة بعد التثبيت. فإن لم ينفع ذلك فالمجلد الذي فيه الأمر غائب عن
متغير PATH لديك: `~/.local/bin` على Linux وmacOS، و`%LOCALAPPDATA%\Programs\AuRecon` على Windows.

**«المحرك الأصلي: غير موجود».** يعمل AuRecon عندئذ ببديله المكتوب بلغة Python: النتائج نفسها لكن أبطأ.
تأتي الحزم بالمحرك؛ ومن المصدر تبنيه باستخدام `cargo build --release` داخل `engine/`.

**لا تكاد تظهر منافذ أو أسماء.** بعض الشبكات، وخصوصًا شبكات الهاتف والشركات، تُسقط هذا النوع من
الحركة. جرّب شبكة أخرى، أو عددًا أقل في المرة: `--rps 20`. يخبرك `aurecon doctor` عندما يُرشَّح DNS،
فيسأل AuRecon عندئذ عبر HTTPS.

**موقع يجيب بـ 403 أو 429 عن كل شيء.** إنه يحمي نفسه من الأدوات. أبطئ باستخدام `--rps 2`، أو اطلب من
المالك السماح لعنوانك. لا يتنكّر AuRecon.

**فحص لا ينتهي.** المفتاح `s` في الشاشة التفاعلية يتخطى وحدة، وCtrl+C ينهي الفحص ويحفظ النتيجة. أو
حدّده من البداية باستخدام `--max-time 900` أو `-p quick`.

**لا يعرض WiFi شيئًا.** انظر `aurecon guide other`: معظم الأنظمة تطلب تشغيل خدمة الموقع أو صلاحيات
المدير.

**فحص SYN غير ممكن.** يحتاج إلى root أو إلى إذن واحد للمحرك؛ ويعرض `aurecon doctor` الأمر. وبدونه
يفتح AuRecon اتصالات عادية تجد المنافذ نفسها.

**رموز أو ألوان غريبة.** استخدم خطًا فيه رموز الإطارات، أو `--no-color`. نافذة أوامر Windows القديمة
تعمل، لكن Windows Terminal أجمل.

**أخطاء الشهادة خلف وكيل الشركة.** اجعل `SSL_CERT_FILE` يشير إلى ملف شهادات شركتك.

## التحديث والإزالة

| ثُبّت بواسطة | التحديث | الإزالة |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | شغّله مرة أخرى | شغّله مع `--uninstall` (`-Uninstall`) |

تبقى فحوصك وإعداداتك. ويعرض `aurecon config path` مكانها.

## الإبلاغ عن خطأ

https://github.com/ZetaGo-Aurum/AuRecon/issues مع مخرجات `aurecon doctor`. واحذف أسماء الأهداف التي
لا ينبغي لغيرك أن يعرفها.
