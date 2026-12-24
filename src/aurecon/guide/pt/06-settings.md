# Configurações e chaves

```
aurecon config                          # todas as configurações e o que significam
aurecon config set language ja          # um dos doze, ou auto para o do seu sistema
aurecon config set scan.profile quick   # a profundidade quando você não diz nenhuma
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # onde está o arquivo
```

Um proxy pode falar HTTP ou SOCKS5, como o Tor (`socks5://127.0.0.1:9050`) ou `ssh -D`.
Ele leva as requisições web e o TLS; o DNS e as varreduras de portas saem diretamente,
então um proxy sozinho não esconde você.

Cada configuração também pode vir do ambiente, o que é prático em contêineres:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

Para uma única execução em outro idioma: `aurecon --lang fr example.com`. Árabe e hindi ficam
melhores na interface web, porque muitos terminais não sabem ligar suas letras.

## Chaves

O AuRecon não precisa de chave. Com uma destas ele encontra mais:

| Chave | Acrescenta | Grátis |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Subdomínios | quase sempre, com limites |
| `keys.urlscan` | Mais páginas arquivadas e subdomínios | sim |
| `keys.hibp` | Lista mais completa de vazamentos de um endereço de e-mail | não |
| `keys.numverify` | Uma segunda opinião sobre números de telefone | sim, com limites |

```
aurecon config set hibp
```

A chave é então pedida e não aparece na tela, por isso não vai parar no histórico do seu
shell. Ela fica no arquivo de configurações, que só você pode ler, e não aparece em nenhum
relatório.

## Listas de palavras

`aurecon data fetch` baixa as listas grandes para `deep`. As suas também servem:
`--names ARQUIVO` para subdomínios, `--paths ARQUIVO` para arquivos e pastas, uma entrada por
linha.

## Completar com Tab

Os pacotes instalados já trazem isso. Caso contrário:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## Está tudo aí?

```
aurecon doctor
```

Verifica motor, WiFi, DNS, terminal, navegador e configurações, e diz o que fazer com cada
falta.
