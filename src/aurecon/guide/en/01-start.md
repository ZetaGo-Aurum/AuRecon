# Start here

AuRecon finds out what a target shows to the world, down to the roots, and says what that
means for its security.

## Your first scan

A practice site full of mistakes comes with the program. It runs on your own machine, so
you can try everything on it:

```
aurecon demo
```

Leave it running, open a second terminal and scan the address it shows. When you are
ready for a site of your own:

```
aurecon example.com
```

You need not say what the target is. AuRecon recognises a site, IP address, network
range, AS number, phone number, email address, @username, device address or file.

## How deep

Depth is measured in karats. The purer the gold, the deeper the dig.

| Depth | Karat | What happens |
|---|---|---|
| `passive` | 10K | Only DNS and public sources. The target's servers see nothing. |
| `quick` | 14K | Ordinary visits: front pages and a short crawl. |
| `standard` | 18K | Adds ports, hidden files and guessed subdomains. |
| `deep` | 24K | All ports, full lists, folders inside folders. Can take hours. |

```
aurecon example.com -p deep -o report.html
```

`standard` and `deep` send many requests. That is allowed only with the owner's
permission, so AuRecon asks once per target. If you say no, it stays at ordinary visits.

## Reading the result

- **Findings** come first, the worst on top, each with its place and the way to fix it.
  Add `--details` for the full explanation.
- **Structure** shows the target as a tree: domain, sites, folders, pages, parameters.
- **Score** starts at 100 and loses points for every kind of problem.

Every scan is kept. `aurecon show` opens the last one again, `aurecon report -o report.html`
turns it into a report.

## In your language

AuRecon starts in English and speaks twelve languages. Choose yours once:

```
aurecon config set language es
```

| | | | |
|---|---|---|---|
| `en` English | `ar` العربية | `de` Deutsch | `es` Español |
| `fr` Français | `hi` हिन्दी | `id` Bahasa Indonesia | `ja` 日本語 |
| `ko` 한국어 | `pt` Português | `ru` Русский | `zh` 中文 |

`auto` follows your system. The same choice is under `F2` in the interactive screen and
under Settings in the web interface.

## Three ways to use it

- `aurecon` opens the interactive screen.
- `aurecon serve` opens the web interface in your browser.
- `aurecon TARGET` works in any terminal and in scripts.

`aurecon --help` lists all commands, `aurecon guide` all pages of this manual.
