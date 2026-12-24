# Настройки и ключи

```
aurecon config                          # все настройки и что они значат
aurecon config set language ja          # один из двенадцати или auto, как в вашей системе
aurecon config set scan.profile quick   # глубина, если вы её не указали
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # где лежит файл
```

Прокси может быть HTTP или SOCKS5, как у Tor (`socks5://127.0.0.1:9050`) или `ssh -D`.
Через него идут веб-запросы и TLS; DNS и сканирование портов идут напрямую, поэтому один
лишь прокси вас не скроет.

Любую настройку можно взять и из окружения, что удобно в контейнерах:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

Для одного запуска на другом языке: `aurecon --lang fr example.com`. Арабский и хинди лучше
выглядят в веб-интерфейсе, потому что многие терминалы не умеют соединять их буквы.

## Ключи

AuRecon не нуждается в ключах. С одним из этих он находит больше:

| Ключ | Что даёт | Бесплатно |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Поддомены | чаще всего, с ограничениями |
| `keys.urlscan` | Больше архивных страниц и поддоменов | да |
| `keys.hibp` | Более полный список утечек для адреса почты | нет |
| `keys.numverify` | Второе мнение о номерах телефонов | да, с ограничениями |

```
aurecon config set hibp
```

Ключ тогда запрашивается и не показывается, поэтому он не попадёт в историю вашей оболочки. Он
лежит в файле настроек, который можете прочитать только вы, и не появляется ни в одном отчёте.

## Списки слов

`aurecon data fetch` скачивает большие списки для `deep`. Подойдут и ваши: `--names ФАЙЛ` для
поддоменов, `--paths ФАЙЛ` для файлов и папок, по одной записи в строке.

## Дополнение по Tab

Установленные пакеты уже содержат его. Иначе:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## Всё ли на месте?

```
aurecon doctor
```

Проверяет движок, WiFi, DNS, терминал, браузер и настройки и говорит, что делать с каждым
недостатком.
