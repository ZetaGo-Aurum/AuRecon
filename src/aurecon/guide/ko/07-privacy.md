# 허가와 개인정보

## 무엇을 스캔해도 되나요

여러분의 시스템, 그리고 소유자가 허락한 시스템입니다. 무엇을, 언제, 얼마나 세게 할지 서면으로
받아 두는 것이 가장 좋습니다. 허가 없는 스캔은 많은 나라에서 범죄입니다. 공개된 버그 바운티
프로그램도 그 규칙 안에서는 허가입니다.

어떤 법의 어떤 조항일까요? AuRecon에는 모든 대륙 102개국의 법률과 조약 139건의 목록이 있으며,
각각 원문 링크가 붙어 있습니다:

```
aurecon laws                 # 설정의 지역에 따른 여러분 나라의 법
aurecon laws japan           # 나라, 또는 europe 같은 대륙
aurecon laws world           # 나라 사이의 조약과 규칙
aurecon laws research        # 선의로 약점을 알리는 사람을 보호하는 곳
```

이 목록은 법률 자문이 아닙니다. 법은 바뀝니다. 중요한 일이라면 변호사에게 물어보세요.

AuRecon은 여러분이 선을 넘지 않도록 돕습니다:

- `passive`와 `quick`은 평범한 방문자나 DNS 조회가 하지 않을 일은 하지 않습니다.
- 그 이상은 모두 먼저 묻고, 여러분의 답을 날짜와 함께 기록 옆의 `permissions.jsonl`에 적습니다.
- 모든 요청에서 이름을 밝히고(`AuRecon/1.0.1`), 크롤링할 때 robots.txt를 따르며, 사이트가
  힘들어하면 속도를 늦춥니다.
- 보고 알릴 뿐입니다. 침입하지 않습니다: 비밀번호 추측도, 익스플로잇도, WiFi 방해도, 보호 장치
  우회도 하지 않습니다.

다른 사람의 시스템에서 무언가를 찾으면 소유자에게, 오직 소유자에게만 알리세요. 많은 사이트가
`/.well-known/security.txt`에 알맞은 주소를 적어 둡니다. AuRecon이 보여 줍니다.

## 컴퓨터 밖으로 나가는 것

대상은 어딘가에서 조회해야 합니다. 다음 서비스들은 여러분이 무엇을 묻는지 알게 됩니다:

| 스캔하는 것 | 질문받은 서비스가 알게 되는 것 |
|---|---|
| 사이트 | 이름: certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | 주소: Shodan InternetDB, ipwho.is, rdap.org, Team Cymru(DNS) |
| | 스크립트 라이브러리의 이름과 버전, 사이트는 제외: osv.dev |
| 네트워크나 AS 번호 | 어느 것인지: rdap.org, RIPEstat, PeeringDB |
| 이메일 주소 | 주소: Gravatar와 Have I Been Pwned 또는 XposedOrNot(그 주소에 대한 질의로), keys.openpgp.org |
| 사용자 이름 | 이름: 확인하는 90개 사이트 |
| 전화번호 | 없음. Numverify 키를 설정한 경우는 예외 |
| 파일, WiFi, 여러분의 네트워크 | 없음 |
| 여러분의 네트워크가 DNS를 막거나 바꿀 때는 무엇이든 | 이름: Cloudflare, 안 되면 Google이나 Quad9(DNS over HTTPS, `network.doh` 참고) |

키를 설정한 서비스에도 묻습니다. `--skip`은 원하지 않는 모듈을 뺍니다. 예:
`--skip subs,history,intel`. AuRecon 자신은 아무것도 모으지 않습니다: 통계도, 계정도, 업데이트
확인도 없습니다.

## 컴퓨터에 남는 것

스캔, 설정, 허가 기록이며 여러분만 읽을 수 있습니다. `aurecon config path`와 `aurecon scans`가
보여 주고, `aurecon scans --delete ID`가 스캔을 지웁니다. 찾은 비밀번호와 키는
`aurecon config set mask_secrets false`로 끄지 않는 한 결과에서 가려집니다.

보고서에 든 이름과 주소 같은 개인정보는 여전히 개인정보입니다. 필요한 것만 보관하고, 필요한
사람에게만 나누고, 나머지는 지우세요.
