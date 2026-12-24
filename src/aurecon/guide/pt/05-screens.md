# A tela interativa e a interface web

## A tela interativa

```
aurecon
```

Digite um alvo, escolha a profundidade em quilates, aperte Enter. O mouse também funciona.

| Tecla | Faz |
|---|---|
| `1` … `5` | Estrutura, achados, tudo o que foi encontrado, módulos, registro |
| `/` | Filtrar o que é mostrado |
| `r` | Salvar um relatório |
| `a` | Varrer de novo |
| `s` | Pular um módulo que demora demais |
| `c` | Parar; o que foi encontrado é mantido |
| `Esc` | Voltar |
| `F1`, `F2`, `F3` | Guia, configurações, leis |
| `Ctrl+Q` | Sair |

Ela cabe tanto em um celular em pé quanto em um monitor largo. Há três ouros para escolher:
`aurecon config set theme white-gold` (ou `rose-gold`, `gold`).

## A interface web

```
aurecon serve
```

Abra o endereço que ela mostra, por exemplo `http://127.0.0.1:7979/?token=...`. O token é novo
a cada início; sem ele ninguém entra. Até quatro varreduras rodam lado a lado, e o navegador
pode ser fechado enquanto isso.

Por padrão só a sua própria máquina chega até ela. Para usá-la do celular ou de um servidor:

```
aurecon serve --host 0.0.0.0           # todos na rede podem chegar ao login
ssh -L 7979:127.0.0.1:7979 my-server   # melhor para um servidor: um túnel
```

Atrás de um proxy seu com HTTPS, informe o host: `--name recon.example.com`. Defina
`AURECON_TOKEN` (pelo menos 16 caracteres) quando o token precisar ser sempre o mesmo.
