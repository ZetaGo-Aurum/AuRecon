# 웹사이트

`aurecon example.com`은 깊이에 맞는 모든 부분을 실행합니다. 한 부분만 실행할 수도 있습니다.

| 명령 | 찾는 것 |
|---|---|
| `aurecon subs example.com` | 인증서 기록, 공개 데이터베이스, 추측으로 얻은 서브도메인과 그중 살아 있는 것 |
| `aurecon dns example.com` | 레코드, 메일 보호(SPF, DMARC, DKIM), 열린 존 전송 |
| `aurecon whois example.com` | 등록 대행자, 날짜, 소유자, 호스팅 |
| `aurecon ports example.com` | 열린 포트와 그곳에서 응답하는 것 |
| `aurecon probe example.com` | 웹 서버가 돌아가는 호스트 |
| `aurecon tech example.com` | 소프트웨어와 버전 |
| `aurecon tls example.com` | 인증서, 프로토콜 버전, 약한 암호 |
| `aurecon headers example.com` | 보안 헤더, 쿠키, CORS |
| `aurecon crawl example.com` | 페이지, 양식, 매개변수, 연락처 |
| `aurecon js example.com` | 스크립트 속의 엔드포인트, 키, 소스 맵, 오래된 라이브러리 |
| `aurecon dirs example.com` | 숨겨진 파일, 백업, 저장소, 관리 페이지 |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST와 응답하는 엔드포인트 |
| `aurecon docs example.com` | 문서와 사진에 숨은 작성자, 소프트웨어, 장소 |
| `aurecon archive example.com` | 웹 아카이브의 옛 주소 |
| `aurecon shots example.com` | 모든 사이트의 화면 사진(Chrome, Chromium 또는 Edge 필요) |
| `aurecon dork example.com` | 직접 열어 볼 검색 엔진 링크 |

## 로그인 뒤쪽

AuRecon에 브라우저의 세션을 주세요:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

쿠키, 토큰, 키는 지정한 호스트에만 보내며, 암호화되지 않은 HTTP로는 직접 `http://`라고 쓴 경우에만 보냅니다. 일부 프로그램이 요구하는 `X-Bug-Bounty` 같은 다른 헤더는 범위 안의 모든 호스트로 갑니다.

“로그아웃”이나 “삭제”처럼 보이는 링크는 어차피 건드리지 않습니다.

## 범위 안에 머물기, 또는 더 멀리

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

대상의 도메인 밖에 있는 것은 목록에 오르지만, 직접 포함하지 않는 한 방문하지 않습니다.

`--exclude`에는 호스트(그 아래 전부 포함), 경로, `10.0.0.0/28` 같은 네트워크를 쓸 수 있습니다. 사설 네트워크로 이어지는 이름도 목록에만 오르고 방문하지 않습니다. 지금 있는 곳에서는 내 공유기를 뜻할 수도 있기 때문입니다. 내부에서 스캔한다면 `--include`로 추가하세요.

## 느리게 또는 빠르게

```
aurecon example.com --rps 5            # 1초에 요청 5개까지
aurecon example.com -c 80 --timeout 5  # 한 번에 80개, 5초 기다림
aurecon example.com --max-time 600     # 10분 뒤에 멈추고 결과는 보관
```

사이트가 “요청이 너무 많다”고 답하면 AuRecon은 스스로 속도를 늦춥니다.

## 더 깊이

```
aurecon data fetch                     # 한 번만: 큰 단어 목록, 약 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages`와 `--depth`는 크롤러가 얼마나 읽을지 정합니다. `--only`, `--also`, `--skip`은 모듈을
이름으로 고릅니다. `aurecon modules`가 목록을 보여 줍니다.

## 여러 대상

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
