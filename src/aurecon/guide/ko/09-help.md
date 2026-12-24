# 문제가 생겼을 때

`aurecon doctor`가 대부분의 원인을 스스로 찾습니다. 나머지는 다음과 같습니다:

**명령을 찾을 수 없습니다.** 설치한 뒤 새 터미널을 여세요. 그래도 안 되면 명령이 있는 폴더가 PATH에
없는 것입니다: Linux와 macOS에서는 `~/.local/bin`, Windows에서는
`%LOCALAPPDATA%\Programs\AuRecon`입니다.

**“네이티브 엔진: 찾을 수 없음”.** 이때 AuRecon은 파이썬 대체품으로 일합니다. 결과는 같고 느릴
뿐입니다. 패키지에는 엔진이 들어 있고, 소스에서는 `engine/`에서 `cargo build --release`로
만듭니다.

**포트나 이름이 거의 나오지 않습니다.** 어떤 네트워크, 특히 모바일과 회사 네트워크는 그런 통신을
버립니다. 다른 네트워크를 쓰거나 한 번에 보내는 양을 줄이세요: `--rps 20`. DNS가 걸러지고 있으면
`aurecon doctor`가 알려 주고, AuRecon은 HTTPS로 묻습니다.

**사이트가 모든 것에 403이나 429로 답합니다.** 도구로부터 자신을 지키는 것입니다. `--rps 2`로 속도를
늦추거나, 소유자에게 여러분의 주소를 허용해 달라고 부탁하세요. AuRecon은 자신을 감추지 않습니다.

**스캔이 끝나지 않습니다.** 대화형 화면의 `s`는 모듈을 건너뛰고, Ctrl+C는 스캔을 끝내고 결과를
보관합니다. 처음부터 `--max-time 900`이나 `-p quick`으로 제한할 수도 있습니다.

**WiFi에 아무것도 나오지 않습니다.** `aurecon guide other`를 보세요. 대부분의 시스템은 위치를 켜거나
관리자 권한을 요구합니다.

**SYN 스캔을 할 수 없습니다.** root나 엔진에 대한 권한 하나가 필요합니다. 명령은 `aurecon doctor`가
보여 줍니다. 없어도 AuRecon은 평범한 연결을 열어 같은 포트를 찾습니다.

**글자나 색이 이상합니다.** 상자 문자가 있는 글꼴이나 `--no-color`를 쓰세요. 옛 Windows 콘솔도
되지만 Windows Terminal이 더 보기 좋습니다.

**회사 프록시 뒤에서 인증서 오류가 납니다.** `SSL_CERT_FILE`이 회사의 인증서 파일을 가리키게 하세요.

## 업데이트와 제거

| 설치 방법 | 업데이트 | 제거 |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | 다시 실행 | `--uninstall`(`-Uninstall`)을 붙여 실행 |

스캔과 설정은 남습니다. 어디에 있는지는 `aurecon config path`가 보여 줍니다.

## 잘못 알리기

https://github.com/ZetaGo-Aurum/AuRecon/issues 에 `aurecon doctor`의 출력과 함께 알려 주세요. 다른
사람이 알면 안 되는 대상의 이름은 빼 주세요.
