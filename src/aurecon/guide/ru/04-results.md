# Отчёты, история и скрипты

## Отчёты

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # по последнему сканированию
aurecon report 3f9a -o report.html --open
```

| Расширение | Для чего |
|---|---|
| `.html` | Для людей: один файл с деревом, картой и фильтрами, открывается в любом браузере без сети |
| `.md`, `.txt` | Заметки, задачи, письма |
| `.csv` | Электронные таблицы |
| `.sarif` | Анализ кода на GitHub и другие инструменты разработчиков |
| `.json`, `.jsonl` | Программы |

Несколько целей дают несколько файлов: `report-example.com.html` и так далее.

## Взгляд назад

```
aurecon scans                # все сканирования
aurecon scans example.com
aurecon show                 # последнее
aurecon show 3f9a --all      # всё дерево; достаточно начала номера
aurecon show -k endpoint     # только один вид
aurecon diff                 # что изменилось с прошлого сканирования
aurecon scans --delete 3f9a
```

## Значения для других инструментов

`--print` выводит по одному значению в строке и ничего больше:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` — это сайты, которые ответили. `--json` выдаёт каждое событие сразу, по одному
объекту JSON в строке.

## В конвейере

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` означает, что вам разрешено проверять цель, поэтому вопросов не будет. Коды выхода:

| Код | Значение |
|---|---|
| 0 | готово |
| 1 | ошибка |
| 2 | команда использована неверно или в списке есть то, что не является целью; остальное всё равно сканируется |
| 3 | находка такой же тяжести, как `--fail-on`, или хуже |
| 130 | остановлено через Ctrl+C; найденное до этого сохраняется |
