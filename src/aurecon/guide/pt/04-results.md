# Relatórios, histórico e scripts

## Relatórios

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # da última varredura
aurecon report 3f9a -o report.html --open
```

| Extensão | Para |
|---|---|
| `.html` | Pessoas: um arquivo só com árvore, mapa e filtros, abre em qualquer navegador, sem internet |
| `.md`, `.txt` | Anotações, issues, e-mail |
| `.csv` | Planilhas |
| `.sarif` | A análise de código do GitHub e outras ferramentas de desenvolvedores |
| `.json`, `.jsonl` | Programas |

Vários alvos geram vários arquivos: `report-example.com.html` e assim por diante.

## Olhar para trás

```
aurecon scans                # todas as varreduras
aurecon scans example.com
aurecon show                 # a última
aurecon show 3f9a --all      # a árvore inteira; basta o começo de um número
aurecon show -k endpoint     # só um tipo de coisa
aurecon diff                 # o que mudou desde a varredura anterior
aurecon scans --delete 3f9a
```

## Valores para outras ferramentas

`--print` escreve um valor por linha e nada mais:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` são os sites que responderam. `--json` transmite cada evento assim que acontece, um
objeto JSON por linha.

## Em um pipeline

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` diz que você pode testar o alvo, então nada é perguntado. Os códigos de saída são:

| Código | Significado |
|---|---|
| 0 | concluído |
| 1 | falhou |
| 2 | comando usado de forma errada, ou algo na lista que não é um alvo; o resto é varrido mesmo assim |
| 3 | um achado tão grave quanto `--fail-on`, ou pior |
| 130 | parado com Ctrl+C; o que foi encontrado até ali é mantido |
