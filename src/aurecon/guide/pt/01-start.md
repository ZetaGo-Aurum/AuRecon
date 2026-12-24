# Comece aqui

O AuRecon descobre o que um alvo mostra ao mundo, até as raízes, e diz o que isso significa
para a segurança dele.

## Sua primeira varredura

Um site de treino cheio de erros vem com o programa. Ele roda na sua própria máquina, então
você pode experimentar tudo nele:

```
aurecon demo
```

Deixe-o rodando, abra um segundo terminal e varra o endereço que ele mostra. Quando estiver
pronto para um site seu:

```
aurecon example.com
```

Não é preciso dizer o que é o alvo. O AuRecon reconhece um site, endereço IP, faixa de rede,
número AS, número de telefone, endereço de e-mail, @usuário, endereço de dispositivo ou
arquivo.

## Até que profundidade

A profundidade é medida em quilates. Quanto mais puro o ouro, mais fundo se cava.

| Profundidade | Quilates | O que acontece |
|---|---|---|
| `passive` | 10K | Só DNS e fontes públicas. Os servidores do alvo não veem nada. |
| `quick` | 14K | Visitas comuns: páginas iniciais e um rastreamento curto. |
| `standard` | 18K | Acrescenta portas, arquivos ocultos e subdomínios adivinhados. |
| `deep` | 24K | Todas as portas, listas completas, pastas dentro de pastas. Pode levar horas. |

```
aurecon example.com -p deep -o report.html
```

`standard` e `deep` enviam muitas requisições. Isso só é permitido com a autorização do dono,
por isso o AuRecon pergunta uma vez por alvo. Se você disser não, ele fica nas visitas comuns.

## Ler o resultado

- **Achados** vêm primeiro, os piores no topo, cada um com o seu lugar e a forma de corrigir.
  Acrescente `--details` para a explicação completa.
- **Estrutura** mostra o alvo como uma árvore: domínio, sites, pastas, páginas, parâmetros.
- **Pontuação** começa em 100 e perde pontos por cada tipo de problema.

Toda varredura é guardada. `aurecon show` reabre a última, `aurecon report -o report.html` a
transforma em relatório.

## No seu idioma

O AuRecon começa em inglês e fala doze idiomas. Escolha o seu uma vez:

```
aurecon config set language es
```

| | | | |
|---|---|---|---|
| `en` English | `ar` العربية | `de` Deutsch | `es` Español |
| `fr` Français | `hi` हिन्दी | `id` Bahasa Indonesia | `ja` 日本語 |
| `ko` 한국어 | `pt` Português | `ru` Русский | `zh` 中文 |

`auto` segue o seu sistema. A mesma escolha está em `F2` na tela interativa e em
Configurações na interface web.

## Três formas de usar

- `aurecon` abre a tela interativa.
- `aurecon serve` abre a interface web no seu navegador.
- `aurecon ALVO` funciona em qualquer terminal e em scripts.

`aurecon --help` lista todos os comandos, `aurecon guide` todas as páginas deste guia.
