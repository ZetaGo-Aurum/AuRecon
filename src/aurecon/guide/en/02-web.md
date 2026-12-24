# Web sites

`aurecon example.com` runs every part that fits the depth. You can also run one part alone.

| Command | Finds |
|---|---|
| `aurecon subs example.com` | Subdomains from certificate logs, public databases and guessing; which ones live |
| `aurecon dns example.com` | Records, mail protection (SPF, DMARC, DKIM), open zone transfers |
| `aurecon whois example.com` | Registrar, dates, owner, hosting |
| `aurecon ports example.com` | Open ports and what answers there |
| `aurecon probe example.com` | Which hosts run a web server |
| `aurecon tech example.com` | Software and versions |
| `aurecon tls example.com` | Certificate, protocol versions, weak ciphers |
| `aurecon headers example.com` | Security headers, cookies, CORS |
| `aurecon crawl example.com` | Pages, forms, parameters, contacts |
| `aurecon js example.com` | Endpoints, keys, source maps and old libraries in scripts |
| `aurecon dirs example.com` | Hidden files, backups, repositories, admin pages |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST and which endpoints answer |
| `aurecon docs example.com` | Authors, software and places hidden in documents and photos |
| `aurecon archive example.com` | Old addresses from web archives |
| `aurecon shots example.com` | Pictures of every site (needs Chrome, Chromium or Edge) |
| `aurecon dork example.com` | Search-engine links for you to open |

## Behind a login

Give AuRecon the session of your browser:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookies, tokens and keys go to the host you name and to no other, over plain HTTP only
when you write `http://` yourself. Other headers, such as the `X-Bug-Bounty` some programs
ask for, go to every host in scope.

Links that look like “log out” or “delete” are left alone anyway.

## Staying inside, or reaching further

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

Anything outside the target's own domain is listed but never visited, unless you include it.

`--exclude` takes hosts with everything below them, paths, and networks such as
`10.0.0.0/28`. Names that lead into a private network are listed but not visited either:
from where you are, they may mean your own router. If you scan from inside, add them with
`--include`.

## Slower or faster

```
aurecon example.com --rps 5            # at most 5 requests per second
aurecon example.com -c 80 --timeout 5  # 80 at once, 5 seconds patience
aurecon example.com --max-time 600     # stop after 10 minutes, keep the result
```

When a site answers “too many requests”, AuRecon slows down by itself.

## Deeper

```
aurecon data fetch                     # once: the big word lists, about 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` and `--depth` set how much the crawler reads. `--only`, `--also` and `--skip`
choose modules by name; `aurecon modules` lists them.

## Many targets

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
