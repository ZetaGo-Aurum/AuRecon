# Laws on hacking, testing and personal data

139 references: 102 countries and 10 international organisations. Last checked: 2026-12. This is no legal advice: laws change, and courts decide what they mean.

This page is written by `scripts/laws.py` from
[laws.json](../src/aurecon/data/laws.json), the list behind these commands:

```sh
aurecon laws                    # every law
aurecon laws japan              # one country, by any of its names: jp, Jepang, 日本
aurecon laws europe             # a continent, or `world` for treaties
aurecon laws research           # a topic: who protects good-faith research
aurecon laws indonesia --details
```

The same list is under `F3` in the interactive screen and under "Laws" in the web interface. When
AuRecon asks for permission, it names the law of the target's country and of yours.

**How to read it.** "Unauthorised access" is the article that makes scanning and entering without
permission a crime or the first step to one. An entry says where to read, not what a court would
decide. A country that is missing has not been looked at yet; that does not mean it has no such law.
Found a mistake or a newer law? See [CONTRIBUTING.md](../CONTRIBUTING.md).

Jump to: [International](#international) · [Africa](#africa) · [Antarctica](#antarctica) · [Asia](#asia) · [Europe](#europe) · [North America](#north-america) · [Oceania](#oceania) · [South America](#south-america)

## International

| Organisation | Law | What it covers |
|---|---|---|
| **Council of Europe** | [Convention on Cybercrime (Budapest Convention, ETS 185)](https://rm.coe.int/1680081561)<br>*Open to countries on every continent; many of the laws in this list follow it.* | Unauthorised access: art. 2<br>Interception: art. 3<br>Damage to data: art. 4<br>Disruption of systems: art. 5<br>Tools and access codes: art. 6<br>Cooperation between countries: arts. 23–35 |
|  | [Second Additional Protocol to the Convention on Cybercrime (CETS 224)](https://rm.coe.int/1680a49dab)<br>*Not in force yet: it needs five ratifications. Investigators will then be able to ask registries in other countries who owns a domain.* | Cooperation between countries: arts. 6–7 |
| **International Telecommunication Union** | [Constitution of the International Telecommunication Union](https://www.itu.int/en/council/Documents/basic-texts/Constitution-E.pdf)<br>*Its members must protect the secrecy of what is sent.* | Interception: art. 37 |
| **United Nations** | [United Nations Convention against Cybercrime (Hanoi Convention, 2024)](https://www.unodc.org/unodc/en/cybercrime/convention/text/convention-full-text.html)<br>*Open for signature until 31 December 2026; it takes effect after 40 ratifications.* | Unauthorised access: art. 7<br>Interception: art. 8<br>Damage to data: art. 9<br>Disruption of systems: art. 10<br>Tools and access codes: art. 11 |
| **Wassenaar Arrangement** | [Wassenaar Arrangement, List of Dual-Use Goods and Technologies](https://www.wassenaar.org/control-lists/)<br>*Its members license the export of intrusion software. Sharing a vulnerability to get it fixed is exempt.* | Tools and access codes: 4.A.5, 4.D.4, 4.E.1.c |

## Africa

| Country | Law | What it covers |
|---|---|---|
| **African Union** | [African Union Convention on Cyber Security and Personal Data Protection (Malabo Convention, 2014)](https://ccdcoe.org/uploads/2018/11/AU-270614-CSConvention.pdf)<br>*In force since 8 June 2023.* | Unauthorised access: art. 29<br>Interception: art. 29<br>Damage to data: art. 29<br>Disruption of systems: art. 29<br>Personal data: arts. 8–23 |
| **Southern African states (SADC)** | [SADC Model Law on Computer Crime and Cybercrime](https://www.itu.int/en/ITU-D/Cybersecurity/Documents/SADC%20Model%20Law%20Cybercrime.pdf)<br>*A model for national laws, not a law by itself.* | Unauthorised access: ss. 4–5<br>Interception: s. 6<br>Damage to data: s. 7<br>Disruption of systems: s. 9<br>Tools and access codes: s. 10 |
| **West African states (ECOWAS)** | [Directive C/DIR/1/08/11 on Fighting Cyber Crime within ECOWAS (2011)](https://ccdcoe.org/uploads/2018/11/ECOWAS-110819-FightingCybercrime.pdf) | Unauthorised access: arts. 4–5<br>Interception: art. 8<br>Damage to data: art. 9<br>Disruption of systems: art. 6<br>Tools and access codes: art. 14<br>Personal data: art. 12 |
| **Algeria** | [Penal Code](https://wipolex-res.wipo.int/edocs/lexdocs/laws/fr/dz/dz046fr.pdf)<br>Code pénal (ordonnance 66-156) | Unauthorised access: art. 394 bis<br>Damage to data: art. 394 ter<br>Tools and access codes: art. 394 quater |
| **Cameroon** | [Law No. 2010/012 on Cybersecurity and Cybercriminality](https://www.antic.cm/images/stories/laws/Law%20relating%20to%20cybersecurity%20and%20cybercriminality%20in%20Cameroon.pdf) | Unauthorised access: s. 68<br>Interception: s. 65<br>Damage to data: s. 66<br>Disruption of systems: s. 66 |
| **Egypt** | [Anti-Cyber and Information Technology Crimes Law, No. 175 of 2018](https://eg.andersen.com/wp-content/uploads/2025/06/Law-No.-175-of-2018-Concerning-Information-Technology-Crimes.pdf)<br>قانون مكافحة جرائم تقنية المعلومات رقم 175 لسنة 2018 | Unauthorised access: art. 14<br>Interception: art. 16<br>Tools and access codes: art. 22 |
| **Ethiopia** | [Computer Crime Proclamation No. 958/2016](https://hornaffairs.com/2016/05/09/ethiopia-computer-crime-proclamation) | Unauthorised access: art. 3<br>Interception: art. 4<br>Damage to data: art. 6<br>Disruption of systems: art. 5<br>Tools and access codes: art. 7 |
| **Ghana** | [Electronic Transactions Act, 2008 (Act 772)](https://csa.gov.gh/resources/Electronic%20Transactions%20Act.pdf) | Unauthorised access: s. 124<br>Interception: s. 124<br>Damage to data: s. 125<br>Tools and access codes: s. 126 |
|  | [Cybersecurity Act, 2020 (Act 1038)](<https://www.csa.gov.gh/resources/cybersecurity_Act_2020(Act_1038).pdf>) | Licence for testers: s. 49 |
| **Kenya** | [Computer Misuse and Cybercrimes Act (No. 5 of 2018)](https://new.kenyalaw.org/akn/ke/act/2018/5/eng@2022-12-31) | Unauthorised access: s. 14<br>Interception: s. 17<br>Disruption of systems: s. 16<br>Tools and access codes: s. 18 |
| **Mauritius** | [Cybersecurity and Cybercrime Act 2021 (Act 16 of 2021)](https://mauritiusassembly.govmu.org/mauritiusassembly/wp-content/uploads/2023/03/act1621.pdf) | Unauthorised access: s. 7<br>Interception: s. 8<br>Damage to data: s. 11<br>Disruption of systems: s. 9<br>Tools and access codes: s. 13 |
| **Morocco** | [Penal Code](https://wipolex-res.wipo.int/edocs/lexdocs/laws/fr/ma/ma088fr.pdf)<br>Code pénal (loi 07-03) | Unauthorised access: art. 607-3<br>Damage to data: art. 607-6<br>Disruption of systems: art. 607-5<br>Tools and access codes: art. 607-10 |
|  | [Cybersecurity Law No. 05-20](https://www.dgssi.gov.ma/fr/textes-legislatifs-et-reglementaires)<br>Loi 05-20 relative à la cybersécurité | Security duties and reports |
| **Nigeria** | [Cybercrimes (Prohibition, Prevention, etc.) Act, 2015 (amended 2024)](https://www.nfiu.gov.ng/images/Downloads/downloads/cybercrime.pdf) | Unauthorised access: s. 6<br>Interception: s. 12<br>Damage to data: s. 16<br>Disruption of systems: s. 8<br>Tools and access codes: s. 28 |
| **Rwanda** | [Law No. 60/2018 on Prevention and Punishment of Cyber Crimes](https://www.minijust.gov.rw/fileadmin/user_upload/Minijust/Publications/Laws/Law.Cyber_Crime_2018.pdf) | Unauthorised access: art. 16<br>Interception: art. 19<br>Damage to data: art. 18<br>Disruption of systems: art. 20 |
| **Senegal** | [Cybercrime Law 2008-11 (Penal Code)](https://wipolex-res.wipo.int/edocs/lexdocs/laws/fr/sn/sn008fr.pdf)<br>Loi 2008-11 sur la cybercriminalité (Code pénal) | Unauthorised access: art. 431-8<br>Interception: art. 431-12<br>Damage to data: art. 431-13<br>Disruption of systems: art. 431-10<br>Tools and access codes: art. 431-32<br>Personal data: art. 431-17 |
| **South Africa** | [Cybercrimes Act 19 of 2020](https://www.gov.za/sites/default/files/gcis_document/202106/44651gon324.pdf) | Unauthorised access: s. 2<br>Interception: s. 3<br>Damage to data: s. 5<br>Disruption of systems: s. 6<br>Tools and access codes: s. 4 |
|  | [Protection of Personal Information Act 4 of 2013 (POPIA)](https://www.gov.za/documents/protection-personal-information-act) | Personal data: ss. 8–25 |
| **Tanzania** | [Cybercrimes Act, 2015 (No. 14 of 2015)](https://tanzlii.org/en/akn/tz/act/2015/14/eng@2015-05-22) | Unauthorised access: s. 4<br>Interception: s. 6<br>Damage to data: s. 7<br>Disruption of systems: s. 9<br>Tools and access codes: s. 10 |
| **Tunisia** | [Decree-Law 2022-54 on Information System Offences](https://www.icnl.org/wp-content/uploads/Decloi54.pdf)<br>Décret-loi 2022-54 relatif aux infractions se rapportant aux systèmes d’information | Unauthorised access: art. 16<br>Interception: art. 18<br>Damage to data: art. 19<br>Disruption of systems: art. 20<br>Tools and access codes: art. 17 |
| **Uganda** | [Computer Misuse Act (Cap. 96)](https://ulii.org/akn/ug/act/2011/2)<br>*The Constitutional Court annulled the 2022 amendment in March 2026.* | Unauthorised access: s. 11<br>Interception: s. 11 |
| **Zambia** | [Cyber Crimes Act, 2025 (No. 4 of 2025)](https://zambialii.org/akn/zm/act/2025/4/eng@2025-04-15) | Unauthorised access: s. 3<br>Damage to data: s. 4 |
|  | [Cyber Security Act, 2025 (No. 3 of 2025)](https://zambialii.org/akn/zm/act/2025/3/eng@2025-04-15) | Licence for testers: ss. 41–52 |
| **Zimbabwe** | [Cyber and Data Protection Act, 2021 (Chapter 12:07)](https://zimlii.org/akn/zw/act/2021/5/eng@2022-03-11)<br>*The numbers are those of the Criminal Law Code, which this act changed.* | Unauthorised access: s. 163<br>Interception: s. 163A<br>Damage to data: s. 163B<br>Disruption of systems: s. 163C<br>Tools and access codes: s. 163E |

## Antarctica

| Country | Law | What it covers |
|---|---|---|
| **Antarctica** | [The Antarctic Treaty](https://documents.ats.aq/keydocs/vol_1/vol1_2_AT_Antarctic_Treaty_e.pdf)<br>*There is no computer crime law for this continent: scientists and their staff stay under the law of their own country (art. VIII).* |  |

## Asia

| Country | Law | What it covers |
|---|---|---|
| **Arab League** | [Arab Convention on Combating Information Technology Offences (2010)](https://www.asianlaws.org/gcld/cyberlawdb/GCC/Arab%20Convention%20on%20Combating%20Information%20Technology%20Offences.pdf) | Unauthorised access: art. 6<br>Interception: art. 7<br>Damage to data: art. 8<br>Tools and access codes: art. 9 |
| **Shanghai Cooperation Organisation** | [Agreement on Cooperation in the Field of International Information Security (Yekaterinburg, 2009)](https://ccdcoe.org/uploads/2018/11/SCO-090616-IISAgreement.pdf) | Cooperation between countries: arts. 3–5 |
| **Armenia** | [Criminal Code (2021)](https://www.arlis.am/documentview.aspx?docid=153080)<br>ՀՀ քրեական օրենսգիրք | Unauthorised access: art. 359<br>Interception: art. 362<br>Damage to data: art. 360<br>Disruption of systems: art. 361<br>Tools and access codes: art. 363 |
| **Bangladesh** | [Cyber Security Act, 2026 (Act 81 of 2026)](https://bdlaws.minlaw.gov.bd/act-details-1710.html)<br>সাইবার সুরক্ষা আইন, ২০২৬ | Unauthorised access: ss. 17–18<br>Damage to data: s. 19<br>Disruption of systems: s. 19 |
| **Brunei** | [Computer Misuse Act (Chapter 194)](https://sherloc.unodc.org/cld/uploads/res/document/computer-misuse-act_html/Brunei_Computer_Misuse.pdf) | Unauthorised access: s. 3<br>Interception: s. 6<br>Damage to data: s. 5<br>Disruption of systems: s. 7 |
| **China** | [Cybersecurity Law (amended, in force since 1 January 2026)](https://cset.georgetown.edu/wp-content/uploads/t0664_cyber_law_2025_EN.pdf)<br>中华人民共和国网络安全法 | Unauthorised access: art. 29<br>Damage to data: art. 29<br>Disruption of systems: art. 29<br>Tools and access codes: art. 29 |
|  | [Criminal Law](https://www.cecc.gov/resources/legal-provisions/criminal-law-of-the-peoples-republic-of-china)<br>中华人民共和国刑法 | Unauthorised access: art. 285<br>Damage to data: art. 286<br>Disruption of systems: art. 286<br>Tools and access codes: art. 285 |
|  | [Provisions on Security Vulnerabilities in Network Products (2021)](https://www.cac.gov.cn/2021-07/13/c_1627761607640342.htm)<br>网络产品安全漏洞管理规定<br>*A vulnerability must not be published before the maker has a fix.* | Protection for security research: art. 9 |
| **Georgia** | [Criminal Code](https://matsne.gov.ge/en/document/view/16426)<br>საქართველოს სისხლის სამართლის კოდექსი | Unauthorised access: art. 284<br>Interception: art. 158<br>Damage to data: art. 286<br>Disruption of systems: art. 286<br>Tools and access codes: art. 285 |
| **Hong Kong** | [Crimes Ordinance (Cap. 200)](https://www.elegislation.gov.hk/hk/cap200) | Unauthorised access: s. 161<br>Damage to data: s. 60 |
|  | [Telecommunications Ordinance (Cap. 106)](https://www.elegislation.gov.hk/hk/cap106) | Unauthorised access: s. 27A |
| **India** | [Information Technology Act, 2000](https://prsindia.org/files/bills_acts/bills_parliament/2021/IT%20Act,%202000.pdf)<br>*Protected government systems have a stricter rule (s. 70).* | Unauthorised access: ss. 43, 66<br>Damage to data: ss. 43, 66<br>Disruption of systems: ss. 43, 66 |
| **Indonesia** | [Criminal Code (Law 1/2023, amended by Law 1/2026)](https://peraturan.bpk.go.id/Download/287456/UU%20Nomor%201%20Tahun%202023.pdf)<br>Kitab Undang-Undang Hukum Pidana (UU 1/2023, diubah UU 1/2026)<br>*Replaces articles 30, 31, 46 and 47 of the UU ITE since 2 January 2026.* | Unauthorised access: Pasal 332<br>Interception: Pasal 258 |
|  | [Electronic Information and Transactions Law (UU ITE)](https://id.wikisource.org/wiki/UU_ITE)<br>Undang-Undang Informasi dan Transaksi Elektronik (UU 11/2008, terakhir diubah UU 1/2024)<br>*Tools for lawful research and testing are not punished; entering a system still needs permission.* | Damage to data: Pasal 32<br>Disruption of systems: Pasal 33<br>Tools and access codes: Pasal 34<br>Protection for security research: Pasal 34 (2) |
|  | [Personal Data Protection Law](https://id.wikisource.org/wiki/Undang-Undang_Republik_Indonesia_Nomor_27_Tahun_2022)<br>Undang-Undang Pelindungan Data Pribadi (UU 27/2022) | Personal data: Pasal 20, 65<br>Security duties and reports: Pasal 35, 46 |
| **Israel** | [Computers Law, 5755-1995](https://www.wipo.int/wipolex/en/legislation/details/15420)<br>חוק המחשבים, התשנ״ה–1995 | Unauthorised access: s. 4<br>Damage to data: s. 2<br>Disruption of systems: s. 2<br>Tools and access codes: s. 6 |
| **Japan** | [Act on Prohibition of Unauthorized Computer Access (Act 128 of 1999)](https://laws.e-gov.go.jp/law/411AC0000000128)<br>不正アクセス行為の禁止等に関する法律（平成11年法律第128号） | Unauthorised access: art. 3<br>Tools and access codes: arts. 4–7 |
|  | [Penal Code (Act 45 of 1907)](https://laws.e-gov.go.jp/law/140AC0000000045)<br>刑法（明治40年法律第45号） | Disruption of systems: art. 234-2<br>Tools and access codes: arts. 168-2, 168-3 |
|  | [Basic Act on Cybersecurity (Act 104 of 2014)](https://laws.e-gov.go.jp/law/426AC1000000104)<br>サイバーセキュリティ基本法（平成26年法律第104号） | Security duties and reports: art. 6 |
|  | [Act on Preventing Damage to Important Computers (Active Cyber Defence, Act 42 of 2025)](https://laws.e-gov.go.jp/law/507AC0000000042)<br>重要電子計算機に対する不正な行為による被害の防止に関する法律（令和7年法律第42号）<br>*Operators of critical infrastructure must report incidents. It takes effect in steps.* | Security duties and reports: arts. 4–5 |
| **Jordan** | [Cybercrime Law No. 17 of 2023](https://www.josa.ngo/publications/33)<br>قانون الجرائم الإلكترونية رقم 17 لسنة 2023<br>*Hiding behind another IP address to commit a crime is an offence of its own (art. 12).* | Unauthorised access: arts. 3–4<br>Interception: art. 7 |
| **Kazakhstan** | [Criminal Code (No. 226-V of 2014)](https://online.zakon.kz/Document/?doc_id=31575252)<br>Уголовный кодекс Республики Казахстан (226-V, 2014) | Unauthorised access: art. 205<br>Damage to data: art. 206<br>Disruption of systems: art. 207<br>Tools and access codes: art. 210 |
| **Malaysia** | [Computer Crimes Act 1997 (Act 563)](https://en.wikisource.org/wiki/Computer_Crimes_Act_1997)<br>*Parliament passed a Cybercrimes Bill in 2026 that replaces it; check whether it is in force.* | Unauthorised access: ss. 3–4<br>Damage to data: s. 5<br>Tools and access codes: s. 6 |
|  | [Cyber Security Act 2024 (Act 854)](https://www.nacsa.gov.my/act854.php) | Licence for testers: s. 27 |
| **Mongolia** | [Criminal Code (2015)](https://legalinfo.mn/mn/detail/11634)<br>Эрүүгийн хууль (2015) | Unauthorised access: art. 26.1<br>Tools and access codes: arts. 26.2, 26.3 |
| **Nepal** | [Electronic Transactions Act, 2063 (2008)](https://sherloc.unodc.org/cld/uploads/res/document/the-electronic-transactions-act-_html/Nepal_Electronic_Transactions_Act.pdf)<br>विद्युतीय (इलेक्ट्रोनिक) कारोबार ऐन, २०६३ | Unauthorised access: s. 45<br>Damage to data: s. 46 |
| **Oman** | [Cybercrime Law (Royal Decree 61/2026)](https://decree.om/2026/rd20260061/)<br>*Replaced the law of 2011 in June 2026.* | Unauthorised access: arts. 5, 7 |
| **Pakistan** | [Prevention of Electronic Crimes Act, 2016 (PECA)](https://pakistancode.gov.pk/english/UY2FqaJw1-apaUY2Fqa-apaUY2Jvbp8%3D-sg-jjjjjjjjjjjjj) | Unauthorised access: s. 3<br>Interception: s. 19<br>Damage to data: ss. 4–5<br>Disruption of systems: s. 5<br>Tools and access codes: s. 15 |
| **Philippines** | [Cybercrime Prevention Act of 2012 (Republic Act No. 10175)](https://lawphil.net/statutes/repacts/ra2012/ra_10175_2012.html) | Unauthorised access: s. 4(a)(1)<br>Interception: s. 4(a)(2)<br>Damage to data: s. 4(a)(3)<br>Disruption of systems: s. 4(a)(4)<br>Tools and access codes: s. 4(a)(5) |
| **Qatar** | [Cybercrime Prevention Law No. 14 of 2014](https://sherloc.unodc.org/cld/uploads/res/document/the-cybercrime-prevention-law_html/Qatar_Cybercrime_Law_unofficial_translation.pdf)<br>قانون مكافحة الجرائم الإلكترونية رقم 14 لسنة 2014 | Unauthorised access: arts. 2–3<br>Interception: art. 4 |
| **Saudi Arabia** | [Anti-Cyber Crime Law (Royal Decree M/17, 2007)](https://www.wipo.int/wipolex/en/text/498373)<br>نظام مكافحة الجرائم المعلوماتية | Unauthorised access: art. 3<br>Interception: art. 3<br>Damage to data: art. 5<br>Disruption of systems: art. 5 |
| **Singapore** | [Computer Misuse Act 1993](https://sso.agc.gov.sg/Act/CMA1993) | Unauthorised access: s. 3<br>Interception: s. 6<br>Damage to data: s. 5<br>Disruption of systems: s. 7<br>Tools and access codes: s. 10 |
|  | [Cybersecurity Act 2018](https://sso.agc.gov.sg/Act/CA2018)<br>*Penetration testing as a service needs a licence.* | Security duties and reports: s. 14<br>Licence for testers: s. 24 |
| **South Korea** | [Network Act (Information and Communications Network Utilization and Information Protection)](https://elaw.klri.re.kr/eng_service/lawViewContent.do?hseq=71563)<br>정보통신망 이용촉진 및 정보보호 등에 관한 법률 | Unauthorised access: art. 48<br>Interception: art. 49<br>Damage to data: art. 49<br>Disruption of systems: art. 48<br>Tools and access codes: art. 48 |
| **Sri Lanka** | [Computer Crime Act, No. 24 of 2007](https://www.srilankalaw.lk/computer-crime-act/) | Unauthorised access: s. 3<br>Interception: s. 8<br>Damage to data: s. 5<br>Tools and access codes: s. 9 |
| **Taiwan** | [Criminal Code](https://law.moj.gov.tw/ENG/LawClass/LawAll.aspx?pcode=C0000001)<br>中華民國刑法 | Unauthorised access: art. 358<br>Damage to data: art. 359<br>Disruption of systems: art. 360<br>Tools and access codes: art. 362 |
| **Thailand** | [Computer Crime Act B.E. 2550 (2007, amended 2017)](https://www.icj.org/wp-content/uploads/2012/12/Thailand-Computer-Crime-Act-2007-eng.pdf)<br>พระราชบัญญัติว่าด้วยการกระทำความผิดเกี่ยวกับคอมพิวเตอร์ พ.ศ. 2550 | Unauthorised access: ss. 5, 7<br>Interception: s. 8<br>Damage to data: s. 9<br>Disruption of systems: s. 10<br>Tools and access codes: s. 13 |
| **Turkey** | [Criminal Code (Law 5237)](https://www.mevzuat.gov.tr/MevzuatMetin/1.5.5237.pdf)<br>Türk Ceza Kanunu (5237) | Unauthorised access: art. 243<br>Interception: art. 243<br>Damage to data: art. 244<br>Disruption of systems: art. 244<br>Tools and access codes: art. 245/A |
|  | [Cybersecurity Law No. 7545 (2025)](https://www.mevzuat.gov.tr/MevzuatMetin/1.5.7545.pdf)<br>Siber Güvenlik Kanunu (7545) | Security duties and reports: art. 7<br>Licence for testers: art. 7 |
| **United Arab Emirates** | [Federal Decree-Law No. 34 of 2021 on Combating Rumours and Cybercrimes](https://uaelegislation.gov.ae/en/legislations/1526)<br>مرسوم بقانون اتحادي رقم 34 لسنة 2021 في شأن مكافحة الشائعات والجرائم الإلكترونية<br>*Hiding behind another IP address to commit a crime is an offence of its own (art. 10).* | Unauthorised access: arts. 2–3<br>Interception: art. 12<br>Disruption of systems: arts. 4–5<br>Personal data: art. 6 |
| **Uzbekistan** | [Criminal Code](https://lex.uz/docs/111457)<br>Уголовный кодекс Республики Узбекистан | Unauthorised access: art. 278-2 |
| **Vietnam** | [Penal Code (100/2015/QH13)](https://wipolex-res.wipo.int/edocs/lexdocs/laws/en/vn/vn086en_1.pdf)<br>Bộ luật Hình sự (100/2015/QH13) | Unauthorised access: art. 289<br>Disruption of systems: art. 287<br>Tools and access codes: arts. 285–286 |
|  | [Cybersecurity Law (116/2025/QH15)](https://english.luatvietnam.vn/lawoncybersecurityno116-2025-qh15dateddecember102025ofthenationalassembly-422396-doc1.html)<br>Luật An ninh mạng (116/2025/QH15)<br>*In force since 1 July 2026.* | Security duties and reports |

## Europe

| Country | Law | What it covers |
|---|---|---|
| **European Union** | [Directive 2013/40/EU on attacks against information systems](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32013L0040) | Unauthorised access: art. 3<br>Interception: art. 6<br>Damage to data: art. 5<br>Disruption of systems: art. 4<br>Tools and access codes: art. 7 |
|  | [Regulation (EU) 2016/679 (GDPR)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679) | Personal data: arts. 5–6<br>Security duties and reports: arts. 32–34 |
|  | [Directive (EU) 2022/2555 (NIS 2)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022L2555)<br>*Every member state has an office that takes vulnerability reports.* | Security duties and reports: arts. 21, 23<br>Protection for security research: art. 12 |
|  | [Regulation (EU) 2022/2554 (DORA)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32022R2554)<br>*Says who may test banks and insurers, and how.* | Licence for testers: arts. 26–27 |
|  | [Regulation (EU) 2024/2847 (Cyber Resilience Act)](https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32024R2847)<br>*Makers must report exploited vulnerabilities since 11 September 2026.* | Security duties and reports: arts. 13–14 |
| **Austria** | [Criminal Code](https://www.ris.bka.gv.at/NormDokument.wxe?Abfrage=Bundesnormen&Gesetzesnummer=10002296&Paragraf=118a)<br>Strafgesetzbuch (StGB) | Unauthorised access: § 118a<br>Interception: § 119a<br>Damage to data: § 126a<br>Disruption of systems: § 126b<br>Tools and access codes: § 126c |
| **Belgium** | [Penal Code (law of 29 February 2024)](https://www.ejustice.just.fgov.be/eli/loi/2024/02/29/2024002088/justel)<br>Code pénal (loi du 29 février 2024)<br>*Replaced the old code, with article 550bis, on 1 September 2026.* | Unauthorised access: arts. 524–530<br>Interception: art. 342<br>Disruption of systems: arts. 531–532<br>Tools and access codes: art. 533 |
|  | [Law of 26 April 2024 (NIS2)](https://ccb.belgium.be/regulation/cvdp)<br>Loi du 26 avril 2024 (NIS2)<br>*Good-faith research is not punished if you keep to its conditions and report the flaw to the owner and to the CCB.* | Protection for security research: arts. 22–23 |
| **Bulgaria** | [Criminal Code](https://sherloc.unodc.org/cld/en/legislation/bgr/criminal_code/special_part_-_chapter_nine_a/article_319a/article_319a.html)<br>Наказателен кодекс | Unauthorised access: art. 319a |
| **Croatia** | [Criminal Code](https://www.zakon.hr/z/98/Kazneni-zakon)<br>Kazneni zakon | Unauthorised access: art. 266<br>Interception: art. 269<br>Damage to data: art. 268<br>Disruption of systems: art. 267<br>Tools and access codes: art. 272 |
| **Czech Republic** | [Criminal Code (Act 40/2009)](https://www.zakonyprolidi.cz/cs/2009-40)<br>Trestní zákoník (40/2009 Sb.) | Unauthorised access: § 230<br>Interception: § 182<br>Damage to data: § 230<br>Tools and access codes: § 231 |
| **Denmark** | [Criminal Code](https://danskelove.dk/straffeloven/263)<br>Straffeloven | Unauthorised access: § 263<br>Interception: § 263 |
| **Estonia** | [Penal Code](https://www.riigiteataja.ee/en/eli/522012015002/consolide)<br>Karistusseadustik | Unauthorised access: § 217<br>Damage to data: § 206<br>Disruption of systems: § 207<br>Tools and access codes: § 216¹ |
| **Finland** | [Criminal Code (39/1889)](https://www.finlex.fi/fi/lainsaadanto/1889/39-001)<br>Rikoslaki (39/1889) | Unauthorised access: ch. 38 § 8<br>Interception: ch. 38 § 3 |
| **France** | [Criminal Code](https://www.legifrance.gouv.fr/codes/id/LEGISCTA000006149839/)<br>Code pénal | Unauthorised access: art. 323-1<br>Interception: art. 226-15<br>Damage to data: art. 323-3<br>Disruption of systems: art. 323-2<br>Tools and access codes: art. 323-3-1 |
|  | [Defence Code](https://www.legifrance.gouv.fr/codes/texte_lc/LEGITEXT000006071307/)<br>Code de la défense<br>*The security agency ANSSI keeps secret who reported a flaw in good faith.* | Protection for security research: art. L2321-4 |
| **Germany** | [Criminal Code](https://www.gesetze-im-internet.de/stgb/__202a.html)<br>Strafgesetzbuch (StGB) | Unauthorised access: § 202a<br>Interception: § 202b<br>Damage to data: § 303a<br>Disruption of systems: § 303b<br>Tools and access codes: § 202c |
| **Greece** | [Penal Code (Law 4619/2019)](https://www.lawspot.gr/nomikes-plirofories/nomothesia/pk/arthro-370d-poinikos-kodikas-nomos-4619-2019)<br>Ποινικός Κώδικας (ν. 4619/2019) | Unauthorised access: art. 370Δ |
| **Hungary** | [Criminal Code (Act C of 2012)](https://net.jogtar.hu/jogszabaly?docid=a1200100.tv)<br>Büntető Törvénykönyv (2012. évi C. törvény) | Unauthorised access: § 423<br>Interception: § 422<br>Damage to data: § 423<br>Disruption of systems: § 423<br>Tools and access codes: § 424 |
| **Iceland** | [General Penal Code (19/1940)](https://wipolex-res.wipo.int/edocs/lexdocs/laws/en/is/is033en.pdf)<br>Almenn hegningarlög (19/1940) | Unauthorised access: art. 228<br>Damage to data: art. 257 |
| **Ireland** | [Criminal Justice (Offences Relating to Information Systems) Act 2017](https://www.irishstatutebook.ie/eli/2017/act/11/enacted/en/html) | Unauthorised access: s. 2<br>Interception: s. 5<br>Damage to data: s. 4<br>Disruption of systems: s. 3<br>Tools and access codes: s. 6 |
| **Italy** | [Criminal Code](https://www.brocardi.it/codice-penale/libro-secondo/titolo-xii/capo-iii/sezione-iv/art615ter.html)<br>Codice penale | Unauthorised access: art. 615-ter<br>Interception: art. 617-quater<br>Damage to data: art. 635-bis<br>Disruption of systems: art. 635-quater<br>Tools and access codes: art. 615-quater |
| **Latvia** | [National Cybersecurity Law](https://likumi.lv/ta/en/en/id/353390-national-cyber-security-law)<br>Nacionālās kiberdrošības likums<br>*Says how to report a vulnerability: within five working days.* | Protection for security research: s. 39 |
|  | [Criminal Law](https://likumi.lv/ta/en/en/id/88966-criminal-law)<br>Krimināllikums | Unauthorised access: s. 241<br>Interception: s. 144<br>Damage to data: s. 243<br>Disruption of systems: s. 243<br>Tools and access codes: s. 244 |
| **Lithuania** | [Criminal Code](https://www.infolex.lt/ta/66150:str198-1)<br>Baudžiamasis kodeksas | Unauthorised access: art. 198-1<br>Interception: art. 198<br>Damage to data: art. 196<br>Disruption of systems: art. 197<br>Tools and access codes: art. 198-2 |
| **Luxembourg** | [Criminal Code](https://police.public.lu/en/legislation/infractions-en-matiere-informatique.html)<br>Code pénal | Unauthorised access: art. 509-1<br>Damage to data: art. 509-3<br>Disruption of systems: art. 509-2 |
| **Malta** | [Criminal Code (Cap. 9)](https://legislation.mt/eli/cap/9/eng/pdf) | Unauthorised access: art. 337C<br>Damage to data: art. 337C<br>Disruption of systems: art. 337C |
| **Netherlands** | [Criminal Code](https://wetten.overheid.nl/BWBR0001854/)<br>Wetboek van Strafrecht | Unauthorised access: art. 138ab<br>Interception: art. 139c<br>Damage to data: art. 350a<br>Disruption of systems: art. 138b<br>Tools and access codes: art. 139d |
| **Norway** | [Penal Code (2005)](https://lovdata.no/dokument/NLE/lov/2005-05-20-28)<br>Straffeloven (2005) | Unauthorised access: § 204<br>Interception: § 205<br>Disruption of systems: § 206<br>Tools and access codes: § 201 |
| **Poland** | [Criminal Code (1997)](https://api.sejm.gov.pl/eli/acts/DU/2025/383/text.pdf)<br>Kodeks karny (1997)<br>*Not punished: looking for a flaw to help the owner, without harm, if you report it at once.* | Unauthorised access: art. 267<br>Interception: art. 267<br>Damage to data: art. 268a<br>Disruption of systems: art. 269a<br>Tools and access codes: art. 269b<br>Protection for security research: art. 269c |
| **Portugal** | [Cybercrime Law (109/2009)](https://www.pgdlisboa.pt/leis/lei_mostra_articulado.php?nid=1137&tabela=leis)<br>Lei do Cibercrime (Lei 109/2009)<br>*Research in the public interest is not punished under the conditions of article 8-A.* | Unauthorised access: art. 6<br>Interception: art. 7<br>Damage to data: art. 4<br>Disruption of systems: art. 5<br>Protection for security research: art. 8-A |
| **Romania** | [Criminal Code (Law 286/2009)](https://legislatie.just.ro/Public/DetaliiDocument/223635)<br>Codul penal (Legea 286/2009) | Unauthorised access: art. 360<br>Interception: art. 361<br>Damage to data: art. 362<br>Disruption of systems: art. 363<br>Tools and access codes: art. 365 |
| **Russia** | [Criminal Code](https://www.consultant.ru/document/cons_doc_LAW_10699/4398865e2a04f4d3cd99e389c6c5d62e684676f1/)<br>Уголовный кодекс Российской Федерации | Unauthorised access: art. 272<br>Damage to data: art. 274<br>Disruption of systems: arts. 274, 274.1<br>Tools and access codes: art. 273<br>Personal data: art. 272.1 |
| **Serbia** | [Criminal Code](https://www.paragraf.rs/propisi/krivicni-zakonik-2019.html)<br>Krivični zakonik | Unauthorised access: art. 302<br>Damage to data: art. 298<br>Disruption of systems: art. 299 |
| **Spain** | [Criminal Code (Organic Law 10/1995)](https://www.boe.es/buscar/act.php?id=BOE-A-1995-25444)<br>Código Penal (Ley Orgánica 10/1995) | Unauthorised access: art. 197 bis<br>Interception: art. 197 bis<br>Damage to data: art. 264<br>Disruption of systems: art. 264 bis<br>Tools and access codes: art. 197 ter |
| **Sweden** | [Criminal Code (1962:700)](https://www.riksdagen.se/sv/dokument-och-lagar/dokument/svensk-forfattningssamling/brottsbalk-1962700_sfs-1962-700/)<br>Brottsbalken (1962:700) | Unauthorised access: ch. 4 § 9 c<br>Interception: ch. 4 § 8<br>Damage to data: ch. 4 § 9 c<br>Disruption of systems: ch. 4 § 9 c |
| **Switzerland** | [Swiss Criminal Code](https://www.fedlex.admin.ch/eli/cc/54/757_781_799/en)<br>Schweizerisches Strafgesetzbuch (StGB) | Unauthorised access: art. 143bis<br>Damage to data: art. 144bis<br>Tools and access codes: art. 143bis |
| **Ukraine** | [Criminal Code](https://zakon.rada.gov.ua/laws/show/2341-14/print)<br>Кримінальний кодекс України<br>*Not punished: searching for vulnerabilities under the official procedure.* | Unauthorised access: art. 361<br>Damage to data: art. 362<br>Tools and access codes: art. 361-1<br>Protection for security research: art. 361 |
| **United Kingdom** | [Computer Misuse Act 1990](https://www.legislation.gov.uk/ukpga/1990/18/contents)<br>*It has no exception for researchers: get permission in writing.* | Unauthorised access: ss. 1–2<br>Damage to data: s. 3<br>Disruption of systems: s. 3<br>Tools and access codes: s. 3A |

## North America

| Country | Law | What it covers |
|---|---|---|
| **Canada** | [Criminal Code (R.S.C. 1985, c. C-46)](https://laws-lois.justice.gc.ca/eng/acts/C-46/section-342.1.html) | Unauthorised access: s. 342.1<br>Interception: s. 184<br>Damage to data: s. 430(1.1)<br>Disruption of systems: s. 430(1.1)<br>Tools and access codes: s. 342.2 |
| **Costa Rica** | [Penal Code (Law 9048)](https://bufetedecostarica.com/wp-content/uploads/2026/04/reforma-de-la-seccion-viii-delitos-informaticos-y-conexos-del-titulo-vii-del-codigo-penal_9048.pdf)<br>Código Penal (Ley 9048) | Disruption of systems: art. 229 ter<br>Tools and access codes: art. 232<br>Personal data: art. 196 bis |
| **Dominican Republic** | [Law 53-07 on High Technology Crimes](https://dgii.gov.do/legislacion/leyesTributarias/Documents/Otras%20Leyes%20de%20Inter%C3%A9s/53-07.pdf)<br>Ley 53-07 sobre Crímenes y Delitos de Alta Tecnología<br>*Still valid where the new Penal Code of August 2026 says nothing else.* | Unauthorised access: art. 6<br>Interception: art. 9<br>Damage to data: art. 10<br>Disruption of systems: art. 11<br>Tools and access codes: arts. 5, 8 |
| **Jamaica** | [Cybercrimes Act, 2015](https://japarliament.gov.jm/attachments/339_The%20Cybercrimes%20Acts,%202015.pdf) | Unauthorised access: s. 3<br>Interception: s. 6<br>Damage to data: s. 5<br>Disruption of systems: s. 7<br>Tools and access codes: s. 10 |
| **Mexico** | [Federal Criminal Code](https://www.diputados.gob.mx/LeyesBiblio/pdf/CPF.pdf)<br>Código Penal Federal | Unauthorised access: arts. 211 bis 1–7<br>Damage to data: arts. 211 bis 1–7 |
| **Panama** | [Penal Code](https://ministeriopublico.gob.pa/wp-content/uploads/2016/09/codigo-penal-2016.pdf)<br>Código Penal | Unauthorised access: art. 289<br>Interception: art. 290<br>Damage to data: art. 290 |
| **Trinidad and Tobago** | [Computer Misuse Act, 2000 (Act 86 of 2000)](https://www.ttparliament.org/wp-content/uploads/2021/10/a2000-86.pdf) | Unauthorised access: s. 3<br>Interception: s. 6<br>Damage to data: s. 5<br>Disruption of systems: s. 7<br>Tools and access codes: s. 8 |
| **United States** | [Computer Fraud and Abuse Act (18 U.S.C. § 1030)](https://www.law.cornell.edu/uscode/text/18/1030)<br>*States have computer crime laws of their own.* | Unauthorised access: § 1030(a)(2)<br>Damage to data: § 1030(a)(5)<br>Disruption of systems: § 1030(a)(5)<br>Tools and access codes: § 1030(a)(6) |
|  | [Wiretap Act (18 U.S.C. § 2511)](https://www.law.cornell.edu/uscode/text/18/2511) | Interception: § 2511 |
|  | [Justice Manual 9-48.000 (Department of Justice)](https://www.justice.gov/jm/jm-9-48000-computer-fraud)<br>*A policy for federal prosecutors, not a law: good-faith security research should not be charged.* | Protection for security research: 9-48.000 |

## Oceania

| Country | Law | What it covers |
|---|---|---|
| **Australia** | [Criminal Code Act 1995](https://www.legislation.gov.au/C2004A04868/latest/text) | Unauthorised access: s. 478.1<br>Damage to data: s. 477.2<br>Disruption of systems: s. 477.3<br>Tools and access codes: ss. 478.3–478.4 |
| **Fiji** | [Cybercrime Act 2021 (Act 3 of 2021)](https://pacliirms.austlii.edu.au/fj/legis/num_act/ca2021112.pdf) | Unauthorised access: s. 5<br>Interception: s. 6<br>Damage to data: s. 7<br>Disruption of systems: s. 7<br>Tools and access codes: s. 8 |
| **Kiribati** | [Cybercrime Act 2021](https://pacliirms.austlii.edu.au/ki/legis/num_act/ca2021112.pdf) | Unauthorised access: s. 7<br>Interception: s. 8<br>Damage to data: s. 9<br>Disruption of systems: s. 10<br>Tools and access codes: s. 11 |
| **New Zealand** | [Crimes Act 1961](https://www.legislation.govt.nz/act/public/1961/43/en/latest/) | Unauthorised access: s. 252<br>Damage to data: s. 250<br>Disruption of systems: s. 250<br>Tools and access codes: s. 251 |
| **Papua New Guinea** | [Cybercrime Code Act 2016](https://database.cyberpolicyportal.org/api/files/1669374918974kul7tpnvh0a.pdf) | Unauthorised access: s. 6<br>Interception: s. 7<br>Damage to data: s. 8<br>Disruption of systems: s. 9 |
| **Samoa** | [Crimes Act 2013](<https://www.rightofassembly.info/assets/downloads/2013_Crimes_Act_(English_version).pdf>) | Unauthorised access: ss. 206–208<br>Interception: s. 209<br>Damage to data: ss. 210–211<br>Disruption of systems: s. 212<br>Tools and access codes: s. 213 |
| **Tonga** | [Computer Crimes Act 2003](https://ago.gov.to/cms/images/LEGISLATION/PRINCIPAL/2003/2003-0014/ComputerCrimesAct_2.pdf) | Unauthorised access: s. 4<br>Interception: s. 7<br>Damage to data: s. 5<br>Disruption of systems: s. 6<br>Tools and access codes: s. 8 |
| **Vanuatu** | [Cybercrime Act No. 22 of 2021](https://pacliirms.austlii.edu.au/vu/legis/num_act/ca2021112.pdf) | Unauthorised access: s. 3<br>Interception: s. 4 |

## South America

| Country | Law | What it covers |
|---|---|---|
| **Argentina** | [Criminal Code (Law 26,388)](https://servicios.infoleg.gob.ar/infolegInternet/anexos/140000-144999/141790/norma.htm)<br>Código Penal (Ley 26.388) | Unauthorised access: art. 153 bis<br>Interception: art. 153<br>Damage to data: art. 183<br>Disruption of systems: art. 197<br>Tools and access codes: art. 183<br>Personal data: art. 157 bis |
| **Brazil** | [Penal Code (Decree-Law 2,848/1940)](https://www.planalto.gov.br/ccivil_03/decreto-lei/del2848compilado.htm)<br>Código Penal (Decreto-Lei 2.848/1940) | Unauthorised access: art. 154-A<br>Disruption of systems: art. 266<br>Tools and access codes: art. 154-A |
|  | [General Data Protection Law (LGPD)](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)<br>Lei Geral de Proteção de Dados (Lei 13.709/2018) | Personal data: art. 7<br>Security duties and reports: arts. 46–48 |
| **Chile** | [Computer Crimes Law No. 21,459](https://www.bcn.cl/leychile/navegar?idNorma=1177743)<br>Ley 21.459 sobre delitos informáticos<br>*Researchers who are registered and report what they find are not punished.* | Unauthorised access: art. 2<br>Interception: art. 3<br>Damage to data: art. 4<br>Disruption of systems: art. 1<br>Tools and access codes: art. 8<br>Protection for security research: art. 2 |
| **Colombia** | [Law 1273 of 2009 (Criminal Code)](https://www.sic.gov.co/recursos_user/documentos/normatividad/Ley_1273_2009.pdf)<br>Ley 1273 de 2009 (Código Penal) | Unauthorised access: art. 269A<br>Interception: art. 269C<br>Damage to data: art. 269D<br>Disruption of systems: art. 269B<br>Tools and access codes: art. 269E<br>Personal data: art. 269F |
| **Ecuador** | [Comprehensive Organic Penal Code](https://wipolex-res.wipo.int/edocs/lexdocs/laws/es/ec/ec112es.pdf)<br>Código Orgánico Integral Penal (COIP) | Unauthorised access: art. 234<br>Interception: art. 230<br>Disruption of systems: art. 232<br>Personal data: art. 229 |
| **Peru** | [Computer Crimes Law No. 30096](https://diariooficial.elperuano.pe/Normas/obtenerDocumento?idNorma=120030)<br>Ley 30096 de Delitos Informáticos<br>*Authorised tests are not punished.* | Unauthorised access: art. 2<br>Interception: art. 7<br>Damage to data: art. 3<br>Disruption of systems: art. 4<br>Tools and access codes: art. 10<br>Protection for security research: art. 12 |
| **Uruguay** | [Penal Code (Law 20,327 of 2024)](https://www.impo.com.uy/bases/leyes-originales/20327-2024)<br>Código Penal (Ley 20.327) | Unauthorised access: art. 297 bis<br>Interception: art. 297 ter<br>Damage to data: art. 358 quater<br>Disruption of systems: art. 358 quater<br>Tools and access codes: art. 358 quinquies<br>Personal data: art. 297 quater |
| **Venezuela** | [Special Law against Computer Crimes (2001)](https://wipolex-res.wipo.int/edocs/lexdocs/laws/es/ve/ve041es.pdf)<br>Ley Especial contra los Delitos Informáticos (2001) | Unauthorised access: art. 6<br>Disruption of systems: art. 7<br>Tools and access codes: art. 10 |
