# Quando algo dá errado

`aurecon doctor` encontra sozinho a maioria das causas. O resto:

**O comando não é encontrado.** Abra um novo terminal depois de instalar. Se não ajudar, a
pasta do comando está faltando no seu PATH: `~/.local/bin` no Linux e no macOS,
`%LOCALAPPDATA%\Programs\AuRecon` no Windows.

**“Motor nativo: não encontrado”.** O AuRecon trabalha então com o substituto em Python: os
mesmos resultados, só mais devagar. Os pacotes trazem o motor; a partir do código-fonte,
compile-o com `cargo build --release` em `engine/`.

**Quase nenhuma porta ou nome.** Algumas redes, sobretudo as móveis e as de empresas,
descartam esse tráfego. Tente outra rede, ou menos de uma vez: `--rps 20`. `aurecon doctor`
avisa quando o DNS está sendo filtrado; o AuRecon então pergunta por HTTPS.

**Um site responde 403 ou 429 a tudo.** Ele se protege contra ferramentas. Vá mais devagar com
`--rps 2`, ou peça ao dono que deixe passar o seu endereço. O AuRecon não se disfarça.

**Uma varredura não acaba nunca.** `s` na tela interativa pula um módulo, Ctrl+C encerra a
varredura e mantém o resultado. Ou limite desde o início com `--max-time 900` ou `-p quick`.

**O WiFi não mostra nada.** Veja `aurecon guide other`: a maioria dos sistemas quer a
localização ligada ou direitos de administrador.

**A varredura SYN não é possível.** Ela precisa de root ou de uma única permissão para o motor; `aurecon doctor`
mostra o comando. Sem ela, o AuRecon abre conexões comuns e encontra as mesmas portas.

**Caracteres ou cores estranhos.** Use uma fonte com caracteres de moldura, ou `--no-color`. O
console antigo do Windows funciona, o Windows Terminal fica mais bonito.

**Erros de certificado atrás do proxy de uma empresa.** Aponte `SSL_CERT_FILE` para o arquivo
de certificados da sua empresa.

## Atualizar e remover

| Instalado com | Atualizar | Remover |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | execute de novo | execute com `--uninstall` (`-Uninstall`) |

As suas varreduras e configurações ficam. `aurecon config path` mostra onde estão.

## Relatar um erro

https://github.com/ZetaGo-Aurum/AuRecon/issues, com a saída de `aurecon doctor`. Deixe de fora
nomes de alvos que outros não devem conhecer.
