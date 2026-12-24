# Contributing

Thank you for wanting to make AuRecon better. Reports, translations, laws, signatures and code are
all welcome, in English or Indonesian.

## What fits

AuRecon looks and explains. It does not break in. A change is welcome when it finds more, finds it
faster, or says it more clearly, and stays within these lines:

- no exploits, password guessing, trying out of found keys, or getting past protection;
- nothing that harms a target or a network: no flooding, no disconnecting of WiFi;
- nothing that follows people: no location tracking, no collections of leaked data, no asking of
  login forms whether somebody has an account;
- anything that sends more than an ordinary visitor would is `Contact.ACTIVE`, so that AuRecon
  asks for permission first.

## Getting started

```sh
git clone https://github.com/ZetaGo-Aurum/AuRecon && cd AuRecon
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cargo build --release --manifest-path engine/Cargo.toml    # optional: the native engine
aurecon demo --scan                                        # scans the practice shop
```

Before you open a pull request:

```sh
ruff check . && mypy && aurecon demo --scan
python scripts/lang.py                                     # are all texts translated?
cargo fmt --manifest-path engine/Cargo.toml && cargo clippy --manifest-path engine/Cargo.toml
```

Try your change on the practice shop of `aurecon demo`, on your own machine, never on somebody
else's site. It has two critical findings; after your change it should still have them.

## Names in the history

The history of this repository names only people whom its owner has invited. So ask in an issue
first; the owner then adds your account to `.github/contributors.txt`. For everybody else the checks
fail, also for bots, and for messages in which an assistant signs as co-author. To hear of that
before you commit:

```sh
git config core.hooksPath .githooks
```

## Where things are

| Folder | What |
|---|---|
| `src/aurecon/modules` | What finds something; one `@module` each. [How a module looks](src/aurecon/guide/en/08-plugins.md) |
| `src/aurecon/core` | The scan itself: scope, limits, HTTP, DNS, findings, scoring, reports, settings |
| `src/aurecon/data` | Signatures, exposed files, sites for usernames, word lists, laws |
| `src/aurecon/ui`, `src/aurecon/web` | Interactive screen and web interface |
| `src/aurecon/lang`, `src/aurecon/guide` | Translations and the guide |
| `engine/src`, `engine/csrc` | The engine: Rust, and C for what only the kernel can do |
| `packaging`, `.github` | Packages, checks, releases ([PUBLISHING](docs/PUBLISHING.md)) |

## Translations

The English text is the key. Every language is one file in `src/aurecon/lang`, and every page of the
guide one file in `src/aurecon/guide/<language>`.

```sh
python scripts/lang.py todo fr > todo.json      # what is missing in French, ready to fill in
python scripts/lang.py add fr todo.json
```

Improving a translation is just as valuable: edit the text in `lang/fr.json` and send it. Words in
`{braces}` and commands stay as they are. For a new language see the top of `scripts/lang.py`.

## Laws

The list lives in `src/aurecon/data/laws.json`; [docs/LAWS.md](docs/LAWS.md) is written from it with
`python scripts/laws.py`. A new entry needs the law's official name, the articles, and a link to the
text, best from an official site. `python scripts/laws.py check` opens every link.

## Signatures and username sites

Write rules yourself, from what you see in answers. Do not copy them from other projects, even free
ones: their licences rarely fit both of ours. Test username rules with
`python scripts/check_sites.py NAME`.

## Licence of your contribution

AuRecon comes under two licences: the GPL 3.0 or later, and the [AuRecon Gold License](LICENSE-GOLD.md)
for those who cannot work under the GPL. By sending a contribution you confirm that it is your own
work, or that you may pass it on, and you allow Aleocrophic to publish it under both. You keep your
copyright. Add `Signed-off-by: Your Name <address>` to the commit (`git commit -s`) to say so.
