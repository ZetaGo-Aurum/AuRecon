# Sites

`aurecon example.com` executa tudo o que cabe na profundidade. Você também pode executar uma
parte só.

| Comando | Encontra |
|---|---|
| `aurecon subs example.com` | Subdomínios de registros de certificados, bases públicas e adivinhação; quais estão ativos |
| `aurecon dns example.com` | Registros, proteção do e-mail (SPF, DMARC, DKIM), transferências de zona abertas |
| `aurecon whois example.com` | Registrador, datas, titular, hospedagem |
| `aurecon ports example.com` | Portas abertas e o que responde nelas |
| `aurecon probe example.com` | Quais hosts têm um servidor web |
| `aurecon tech example.com` | Software e versões |
| `aurecon tls example.com` | Certificado, versões do protocolo, cifras fracas |
| `aurecon headers example.com` | Cabeçalhos de segurança, cookies, CORS |
| `aurecon crawl example.com` | Páginas, formulários, parâmetros, contatos |
| `aurecon js example.com` | Endpoints, chaves, source maps e bibliotecas antigas nos scripts |
| `aurecon dirs example.com` | Arquivos ocultos, cópias de segurança, repositórios, páginas de administração |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST e quais endpoints respondem |
| `aurecon docs example.com` | Autores, software e lugares escondidos em documentos e fotos |
| `aurecon archive example.com` | Endereços antigos dos arquivos da web |
| `aurecon shots example.com` | Imagens de cada site (precisa de Chrome, Chromium ou Edge) |
| `aurecon dork example.com` | Links de busca para você abrir |

## Atrás de um login

Dê ao AuRecon a sessão do seu navegador:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookies, tokens e chaves vão só ao host que você nomeia, e por HTTP sem criptografia só se
você mesmo escrever `http://`. Outros cabeçalhos, como o `X-Bug-Bounty` que alguns
programas pedem, vão a todos os hosts do escopo.

Links que parecem “sair” ou “excluir” não são tocados de qualquer forma.

## Ficar dentro ou ir mais longe

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

O que está fora do domínio do alvo é listado, mas nunca visitado, a não ser que você o inclua.

`--exclude` aceita hosts com tudo o que há abaixo deles, caminhos e redes como
`10.0.0.0/28`. Nomes que levam a uma rede privada também são apenas listados: de onde você
está, podem ser o seu próprio roteador. Se você varre de dentro, inclua-os com
`--include`.

## Mais devagar ou mais rápido

```
aurecon example.com --rps 5            # no máximo 5 requisições por segundo
aurecon example.com -c 80 --timeout 5  # 80 de uma vez, 5 segundos de paciência
aurecon example.com --max-time 600     # parar após 10 minutos, manter o resultado
```

Quando um site responde “requisições demais”, o AuRecon desacelera sozinho.

## Mais fundo

```
aurecon data fetch                     # uma vez: as listas grandes, cerca de 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` e `--depth` definem quanto o rastreador lê. `--only`, `--also` e `--skip` escolhem
módulos pelo nome; `aurecon modules` mostra a lista.

## Muitos alvos

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
