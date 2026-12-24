# Publishing AuRecon

[Bahasa Indonesia](PUBLISHING.id.md)

One button publishes a release: GitHub release, package repositories for apt, Termux, pacman, dnf
and zypper, container image, Scoop and Homebrew. This page is for whoever holds the keys.

## Once: the setup

Everything can be done in a browser, also on a phone.

1. **Bring the code to `main`.** Installers, Homebrew and the button read from there.

2. **Switch on Pages.** Repository → Settings → Pages → Build and deployment → Source:
   **GitHub Actions**. The repositories will live at `https://zetago-aurum.github.io/AuRecon/`.

3. **Make a signing key**, so that nobody can slip a false package in between. In any Linux,
   macOS or Termux (`pkg install gnupg`):

   ```sh
   gpg --batch --passphrase '' --quick-gen-key "AuRecon packages" rsa4096 sign never
   gpg --armor --export-secret-keys "AuRecon packages" > aurecon-signing-key.asc
   ```

   Then Settings → Secrets and variables → Actions → New repository secret. Name:
   `APT_GPG_PRIVATE_KEY`; value: the whole text of `aurecon-signing-key.asc`.

   Keep that file somewhere safe that is not online, and nowhere else. Whoever has it can publish
   packages in your name. If it gets lost, every user has to trust a new key by hand.

   Without the secret a release still works. The repositories are then unsigned, and the installer
   says so. You can add the key at any later release: whoever installed before keeps getting updates,
   and has the signature checked from the next run of `install.sh` on.

4. **Let people report weaknesses in private**: Settings → Advanced Security → Private vulnerability
   reporting → Enable. [SECURITY.md](../SECURITY.md) sends them there.

5. **Press the button** (next section).

6. **Look at the container image** after the first release: your profile → Packages → aurecon. If
   it says *Private*, nobody else can fetch it: Package settings → Change visibility.

7. **PyPI, if you want `pip install aurecon`.** Nobody has to approve it there, so this command
   works wherever there is a Python, without our installer before it; in Termux after `pkg install
   python`. Make an account at [pypi.org](https://pypi.org/account/register/) and turn on its two-step
   login. Then, under [Publishing](https://pypi.org/manage/account/publishing/), add a *pending
   publisher* for GitHub:

   | Field | Value |
   |---|---|
   | PyPI Project Name | `aurecon` |
   | Owner | `ZetaGo-Aurum` |
   | Repository name | `AuRecon` |
   | Workflow name | `pypi.yml` |
   | Environment name | `pypi` |

   Now **Actions → PyPI → Run workflow** puts the newest release there. No password or token is
   needed, and later releases follow by themselves. The name is yours only after that first upload.

## Every release

```sh
python scripts/version.py 1.1.0      # raises it in every file; not needed for the first release
```

Write what is new under `## 1.1.0 (date)` in `CHANGELOG.md`, and bring both to `main`. Then:

**Actions → Release → Run workflow → main.**

It runs all checks on Linux and Windows, builds each package once, installs it on a dozen
systems, and only then publishes those same files:

| Where | How people get it |
|---|---|
| GitHub release with tag `v1.1.0` | `install.sh`, `install.ps1`, by hand; `SHA256SUMS` lies beside it |
| Pages: `apt/`, `termux/`, `arch/`, `rpm/` | `apt install aurecon`, `pkg install aurecon`, `pacman -S aurecon`, `dnf install aurecon` |
| Pages: `aurecon.json` | `scoop install …/aurecon.json` |
| `Formula/aurecon.rb` on `main` | `brew install zetago-aurum/aurecon/aurecon` |
| `ghcr.io/zetago-aurum/aurecon` | `docker run`, for x86-64 and ARM |
| PyPI, after step 7 | `pip install aurecon`, `pipx install aurecon` |

If a check fails, nothing is published. Mend it and press the button again. A published version is
never replaced: raise the number instead.

The release page names github-actions as its author. To have your own name there, save a draft before
you press the button: Releases → Draft a new release → Tag `v1.1.0` → Save draft. The workflow fills
it with the packages and the text, and publishes it.

GitHub is often short of Macs, so a release does not wait for them. The checks on macOS run whenever
a commit arrives: look at the last CI run on `main` before you press the button. If it says that a
macOS job was *cancelled*, there was no Mac within fifteen minutes; open it and choose Re-run failed
jobs.

The last step, **Installs**, then goes to the public addresses like anybody else and installs AuRecon
with apt, pkg, pacman, dnf, zypper, Homebrew, Scoop, pipx, Docker and the two scripts. **Actions →
Installs → Run workflow** repeats that whenever you like, for example when somebody reports trouble.
If the run is red only because a Mac was *cancelled* in this step, the release is out all the same.

## By hand

```sh
packaging/engine.sh build/engines              # needs zig, cargo-zigbuild and, for Android, the NDK
python packaging/build.py deb termux pacman rpm portable windows wheels
python packaging/build.py repos --site https://example.org/aurecon --sign "AuRecon packages"
```

`dist/` then holds the packages and `public/` a folder for any web server. The same source gives
the same bytes. To try the folder, serve it with `python -m http.server` and give the installer its
address: `AURECON_SITE=http://… sh install.sh`.

## Into the collections of the systems

With the repository above, `apt install AuRecon` works after one line of setup. To do without that
line, a system has to adopt AuRecon. That is up to them, takes time, and usually needs a project
that people already use.

| Collection | Way in | Good to know |
|---|---|---|
| **Kali** | [New tool request](https://www.kali.org/docs/tools/submitting-tools/), with the text below | Needs a release, not just a repository |
| **Debian**, then Ubuntu and Mint | An [ITP bug](https://www.debian.org/devel/wnpp/), then a sponsor through [mentors.debian.net](https://mentors.debian.net/) | Debian wants its own `python3-…` packages in place of the bundled libraries |
| **Termux**, main | Not possible | Its [policy](https://github.com/termux/termux-packages/blob/master/CONTRIBUTING.md) leaves out tools for pentesting and OSINT |
| **Termux User Repository** | A `build.sh` for [TUR](https://github.com/termux-user-repository/tur) | Has a part of its own for such tools, `tur-hacking` |
| **Arch (AUR)** | An account at aur.archlinux.org, then push `packaging/aur/PKGBUILD` with its `.SRCINFO` | Yours at once, no approval |
| **Homebrew**, core | A pull request to homebrew-core | [At least](https://docs.brew.sh/Package-Acceptance-Policy) 225 stars, 90 forks or 90 watchers when the author asks, 75 / 30 / 30 when somebody else does |
| **winget** | Not yet | [Takes](https://github.com/microsoft/winget-pkgs) MSIX, MSI and EXE installers; AuRecon comes as a folder in a zip |

For the AUR:

```sh
git clone ssh://aur@aur.archlinux.org/aurecon.git && cd aurecon
cp ../AuRecon/packaging/aur/PKGBUILD .
makepkg --printsrcinfo > .SRCINFO
git add PKGBUILD .SRCINFO && git commit -m "aurecon 1.1.0" && git push
```

For Kali, at bugs.kali.org → Report issue → category *New Tool Requests*, reproducibility *N/A*,
severity *minor*, priority *normal*, summary *AuRecon - Deep reconnaissance for web, network, WiFi,
phone and people*:

```text
[Name] - AuRecon
[Version] - 1.0.1
[Homepage] - https://github.com/ZetaGo-Aurum/AuRecon
[Download] - https://github.com/ZetaGo-Aurum/AuRecon/releases
[Author] - Aleocrophic
[Licence] - GPL-3.0-or-later (or a commercial licence)
[Description] - Maps a target down to its roots: subdomains, ports, services, TLS, pages, hidden
  files, scripts, APIs and documents, besides WiFi, local networks, phone numbers, email addresses
  and usernames. It explains every finding, asks for permission before active tests, and has an
  interactive screen, a web interface and reports as HTML, JSON and SARIF, in twelve languages.
[Dependencies] - Python 3.10 or newer; the engine is one static binary (Rust and C). Optional:
  chromium for screenshots
[Similar tools] - amass, bbot, spiderfoot, theharvester
[Activity] - Started in December 2026, in active development
[How to install] - curl -fsSL https://zetago-aurum.github.io/AuRecon/install.sh | sh
[How to use] - aurecon demo --scan; aurecon example.com
[Packaged] - Yes, a .deb for amd64, arm64, armhf, i386 and riscv64 is part of every release
```

## If something goes wrong

- **A bad release**: delete it under Releases, together with its tag, raise the version and
  release again. `apt upgrade` takes people forward, never back.
- **The key got into wrong hands**: delete the secret, make a new key, release again, and say so
  in the notes. Users run the installer once more to trust the new key.
- **The Pages job is refused**: Settings → Environments → github-pages must allow `main`.
