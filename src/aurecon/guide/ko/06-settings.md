# 설정과 키

```
aurecon config                          # 모든 설정과 그 뜻
aurecon config set language ja          # 열둘 중 하나, 또는 시스템 언어는 auto
aurecon config set scan.profile quick   # 지정하지 않을 때의 깊이
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # 파일이 있는 곳
```

프록시는 HTTP나 SOCKS5를 쓸 수 있습니다. 예를 들어 Tor(`socks5://127.0.0.1:9050`)나 `ssh -D`입니다. 프록시는 웹 요청과 TLS를 전달하고 DNS와 포트 스캔은 직접 나가므로, 프록시만으로는 신원이 숨겨지지 않습니다.

모든 설정은 환경 변수로도 줄 수 있어 컨테이너에서 편리합니다:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

한 번만 다른 언어로 실행하려면: `aurecon --lang fr example.com`. 아랍어와 힌디어는 글자를 이어
쓰지 못하는 터미널이 많아 웹 화면에서 가장 잘 보입니다.

## 키

AuRecon에는 키가 필요 없습니다. 다음 중 하나가 있으면 더 많이 찾습니다:

| 키 | 더해지는 것 | 무료 |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | 서브도메인 | 대부분 무료, 제한 있음 |
| `keys.urlscan` | 더 많은 보관 페이지와 서브도메인 | 예 |
| `keys.hibp` | 이메일 주소의 유출에 대한 더 완전한 목록 | 아니요 |
| `keys.numverify` | 전화번호에 대한 두 번째 의견 | 예, 제한 있음 |

```
aurecon config set hibp
```

그러면 키를 묻되 화면에 보여 주지 않으므로 셸 기록에 남지 않습니다. 키는 여러분만 읽을 수 있는
설정 파일에 있으며 어떤 보고서에도 나타나지 않습니다.

## 단어 목록

`aurecon data fetch`는 `deep`에 쓰는 큰 목록을 내려받습니다. 여러분의 목록도 됩니다: 서브도메인은
`--names FILE`, 파일과 폴더는 `--paths FILE`이며 한 줄에 하나씩 적습니다.

## Tab으로 자동 완성

설치한 패키지에는 들어 있습니다. 그렇지 않다면:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## 모두 갖춰졌나요?

```
aurecon doctor
```

엔진, WiFi, DNS, 터미널, 브라우저, 설정을 확인하고 빠진 것마다 어떻게 하면 되는지 알려 줍니다.
