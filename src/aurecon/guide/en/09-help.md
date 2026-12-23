# When something goes wrong

`aurecon doctor` finds most causes by itself. The rest:

**The command is not found.** Open a new terminal after installing. If that does not help,
the folder with the command is missing from your PATH: `~/.local/bin` on Linux and macOS,
`%LOCALAPPDATA%\Programs\AuRecon` on Windows.

**“Native engine: not found”.** AuRecon then works with its stand-in in Python: the same
results, only slower. Packages bring the engine along; from source you build it with
`cargo build --release` in `engine/`.

**Hardly any ports or names.** Some networks, above all mobile ones and those of companies,
drop such traffic. Try another network, or fewer at once: `--rps 20`. `aurecon doctor`
tells you when DNS is being filtered; AuRecon then asks over HTTPS.

**A site answers 403 or 429 to everything.** It protects itself against tools. Slow down
with `--rps 2`, or ask the owner to let your address through. AuRecon does not disguise
itself.

**A scan takes forever.** `s` in the interactive screen skips a module, Ctrl+C ends the
scan and keeps the result. Limit it from the start with `--max-time 900` or `-p quick`.

**WiFi shows nothing.** See `aurecon guide other`: most systems want location switched on
or administrator rights.

**SYN scan is not possible.** It needs root or one permission for the engine; `aurecon doctor`
shows the command. Without it AuRecon opens ordinary connections, which finds the same ports.

**Strange characters or colours.** Use a font with box characters, or `--no-color`. The old
Windows console works, Windows Terminal looks better.

**Certificate errors behind a company proxy.** Point `SSL_CERT_FILE` at the certificate
file of your company.

## Updating and removing

| Installed with | Update | Remove |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | run it again | run it with `--uninstall` (`-Uninstall`) |

Your scans and settings stay. `aurecon config path` shows where they are.

## Reporting a mistake

https://github.com/ZetaGo-Aurum/AuRecon/issues, with the output of `aurecon doctor`. Leave
out names of targets that others should not know.
