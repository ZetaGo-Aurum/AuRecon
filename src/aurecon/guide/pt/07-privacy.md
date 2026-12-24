# Permissão e privacidade

## O que você pode varrer

Os seus próprios sistemas e aqueles cujo dono permitiu, de preferência por escrito: o quê,
quando e com que intensidade. Varrer sem permissão é crime em muitos países. Um programa
público de recompensa por falhas também é uma permissão, dentro das suas regras.

Qual lei e qual artigo? O AuRecon traz uma lista de 139 leis e tratados de 102 países de todos
os continentes, cada um com um link para o texto:

```
aurecon laws                 # a sua, conforme a região nas configurações
aurecon laws japan           # um país, ou um continente como europe
aurecon laws world           # tratados e regras entre países
aurecon laws research        # quem protege quem relata falhas de boa-fé
```

A lista não é aconselhamento jurídico. As leis mudam; consulte um advogado quando importar.

O AuRecon ajuda você a ficar do lado certo da linha:

- `passive` e `quick` não fazem nada que um visitante comum ou uma consulta DNS não faria.
- Tudo o que vai além pergunta antes e grava a sua resposta com a data em
  `permissions.jsonl`, ao lado do histórico.
- Ele diz o próprio nome em cada requisição (`AuRecon/1.0.1`), respeita o robots.txt ao
  rastrear e desacelera quando um site está sofrendo.
- Ele olha e relata. Não invade: nada de adivinhar senhas, nada de exploits, nada de
  perturbar o WiFi, nada de contornar proteções.

Se você encontrar algo no sistema de outra pessoa, conte ao dono, e só ao dono. Muitos sites
indicam o endereço certo em `/.well-known/security.txt`; o AuRecon mostra.

## O que sai da sua máquina

Os seus alvos precisam ser consultados em algum lugar. Estes serviços ficam sabendo o que você
pergunta:

| Você varre | Os serviços consultados ficam sabendo |
|---|---|
| um site | o nome: certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | os endereços: Shodan InternetDB, ipwho.is, rdap.org, Team Cymru (DNS) |
| | nomes e versões de bibliotecas de scripts, sem o site: osv.dev |
| uma rede ou um número AS | qual é: rdap.org, RIPEstat, PeeringDB |
| um endereço de e-mail | o endereço: Gravatar e Have I Been Pwned ou XposedOrNot (como uma pergunta sobre ele), keys.openpgp.org |
| um nome de usuário | o nome: os 90 sites verificados |
| um número de telefone | nada, a não ser que você defina uma chave do Numverify |
| um arquivo, WiFi, a sua rede | nada |
| qualquer coisa, se a sua rede bloqueia ou distorce o DNS | os nomes: Cloudflare, senão Google ou Quad9 (DNS sobre HTTPS, veja `network.doh`) |

Os serviços para os quais você define uma chave também são consultados. `--skip` deixa de fora
os módulos que você não quer, por exemplo `--skip subs,history,intel`. O AuRecon em si não
coleta nada: nem estatísticas, nem contas, nem busca de atualizações.

## O que fica na sua máquina

Varreduras, configurações e permissões, que só você pode ler. `aurecon config path` e
`aurecon scans` as mostram, `aurecon scans --delete ID` apaga uma varredura. Senhas e chaves
encontradas ficam mascaradas nos resultados, a não ser que você desligue isso com
`aurecon config set mask_secrets false`.

Dados pessoais em um relatório, como nomes e endereços, continuam sendo dados pessoais. Guarde
o que precisar, compartilhe só com quem precisar e apague o resto.
