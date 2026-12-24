# Сайты

`aurecon example.com` запускает всё, что соответствует глубине. Любую часть можно запустить и
отдельно.

| Команда | Находит |
|---|---|
| `aurecon subs example.com` | Поддомены из журналов сертификатов, открытых баз и подбора; какие из них живы |
| `aurecon dns example.com` | Записи, защита почты (SPF, DMARC, DKIM), открытая передача зоны |
| `aurecon whois example.com` | Регистратор, даты, владелец, хостинг |
| `aurecon ports example.com` | Открытые порты и что на них отвечает |
| `aurecon probe example.com` | На каких хостах работает веб-сервер |
| `aurecon tech example.com` | Программы и версии |
| `aurecon tls example.com` | Сертификат, версии протокола, слабые шифры |
| `aurecon headers example.com` | Заголовки безопасности, cookie, CORS |
| `aurecon crawl example.com` | Страницы, формы, параметры, контакты |
| `aurecon js example.com` | Конечные точки, ключи, source maps и старые библиотеки в скриптах |
| `aurecon dirs example.com` | Скрытые файлы, резервные копии, репозитории, страницы администрирования |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST и какие конечные точки отвечают |
| `aurecon docs example.com` | Авторы, программы и места, скрытые в документах и фотографиях |
| `aurecon archive example.com` | Старые адреса из веб-архивов |
| `aurecon shots example.com` | Снимки каждого сайта (нужен Chrome, Chromium или Edge) |
| `aurecon dork example.com` | Ссылки для поисковиков, которые вы открываете сами |

## За страницей входа

Передайте AuRecon сеанс вашего браузера:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookie, токены и ключи отправляются только тому хосту, который вы назвали, а по
незашифрованному HTTP — только если вы сами написали `http://`. Остальные заголовки,
например `X-Bug-Bounty`, который требуют некоторые программы, идут всем хостам области
проверки.

Ссылки, похожие на «выйти» или «удалить», он в любом случае не трогает.

## Оставаться внутри или идти дальше

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

Всё, что лежит за пределами домена цели, попадает в список, но не посещается, если вы сами
этого не включите.

`--exclude` принимает хосты со всем, что под ними, пути и сети вроде `10.0.0.0/28`. Имена,
ведущие в частную сеть, тоже только попадают в список: с вашей стороны это может быть ваш
собственный роутер. Если вы сканируете изнутри, добавьте их через `--include`.

## Медленнее или быстрее

```
aurecon example.com --rps 5            # не больше 5 запросов в секунду
aurecon example.com -c 80 --timeout 5  # 80 одновременно, ждать 5 секунд
aurecon example.com --max-time 600     # остановиться через 10 минут, сохранить результат
```

Когда сайт отвечает «слишком много запросов», AuRecon сам замедляется.

## Глубже

```
aurecon data fetch                     # один раз: большие списки слов, около 5 МБ
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` и `--depth` задают, сколько читает обходчик. `--only`, `--also` и `--skip` выбирают
модули по имени; `aurecon modules` перечисляет их.

## Много целей

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
