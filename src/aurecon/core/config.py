# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""User settings: one TOML file, overridable by environment variables."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from aurecon.core import paths
from aurecon.core.i18n import T

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - exercised on Python 3.10 only
    import tomli as tomllib

# section.key -> (default, description)
SETTINGS: dict[str, tuple[Any, T]] = {
    "general.language": ("auto", T("Interface language: auto, en or id", "Bahasa tampilan: auto, en, atau id")),
    "general.theme": ("gold", T("Theme: gold, white-gold or rose-gold", "Tema: gold, white-gold, atau rose-gold")),
    "general.region": ("auto", T("Country for local phone numbers, e.g. ID", "Negara untuk nomor telepon lokal, mis. ID")),
    "scan.profile": ("standard", T("Default depth: passive, quick, standard or deep", "Kedalaman bawaan: passive, quick, standard, atau deep")),
    "scan.concurrency": (30, T("Parallel HTTP requests", "Jumlah request HTTP paralel")),
    "scan.rps": (0, T("Requests per second, 0 = no fixed limit", "Request per detik, 0 = tanpa batas tetap")),
    "scan.timeout": (12, T("Seconds to wait for a response", "Detik menunggu balasan")),
    "scan.user_agent": ("", T("Own User-Agent, empty = AuRecon", "User-Agent sendiri, kosong = AuRecon")),
    "scan.robots": (True, T("Follow robots.txt while crawling", "Patuhi robots.txt saat crawling")),
    "scan.mask_secrets": (True, T("Hide the middle of found secrets", "Samarkan bagian tengah rahasia yang ditemukan")),
    "network.proxy": ("", T("HTTP proxy, e.g. http://127.0.0.1:8080", "Proxy HTTP, mis. http://127.0.0.1:8080")),
    "network.resolvers": ([], T("DNS servers, empty = system", "Server DNS, kosong = bawaan sistem")),
    "network.doh": ("auto", T("DNS over HTTPS: auto, always or never", "DNS lewat HTTPS: auto, always, atau never")),
    "network.doh_url": ("https://cloudflare-dns.com/dns-query", T("DNS over HTTPS server", "Server DNS lewat HTTPS")),
    "keys.shodan": ("", T("Shodan API key", "API key Shodan")),
    "keys.securitytrails": ("", T("SecurityTrails API key", "API key SecurityTrails")),
    "keys.virustotal": ("", T("VirusTotal API key", "API key VirusTotal")),
    "keys.otx": ("", T("AlienVault OTX API key", "API key AlienVault OTX")),
    "keys.github": ("", T("GitHub token", "Token GitHub")),
    "keys.chaos": ("", T("ProjectDiscovery Chaos API key", "API key ProjectDiscovery Chaos")),
    "keys.urlscan": ("", T("urlscan.io API key", "API key urlscan.io")),
    "keys.hibp": ("", T("Have I Been Pwned API key", "API key Have I Been Pwned")),
    "keys.numverify": ("", T("Numverify API key", "API key Numverify")),
    "keys.merklemap": ("", T("MerkleMap API key", "API key MerkleMap")),
    "legal.accepted": (False, T("Terms of use accepted", "Ketentuan pemakaian sudah disetujui")),
}

CHOICES: dict[str, tuple[str, ...]] = {
    "general.language": ("auto", "en", "id"),
    "general.theme": ("gold", "white-gold", "rose-gold"),
    "scan.profile": ("passive", "quick", "standard", "deep"),
    "network.doh": ("auto", "always", "never"),
}


class ConfigError(ValueError):
    pass


def _coerce(name: str, value: Any) -> Any:
    """Converts text from the command line or environment to the right type."""
    if name not in SETTINGS:
        raise ConfigError(name)
    default = SETTINGS[name][0]
    if isinstance(default, bool):
        if isinstance(value, bool):
            return value
        if str(value).lower() in ("1", "true", "yes", "on", "ya"):
            return True
        if str(value).lower() in ("0", "false", "no", "off", "tidak"):
            return False
        raise ConfigError(f"{name}: true/false")
    if isinstance(default, int):
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise ConfigError(f"{name}: number") from None
        if number < 0:
            raise ConfigError(f"{name}: >= 0")
        return number
    if isinstance(default, list):
        return [str(v).strip() for v in (value if isinstance(value, list) else str(value).split(",")) if str(v).strip()]
    text = str(value).strip()
    if name in CHOICES and text not in CHOICES[name]:
        raise ConfigError(f"{name}: {', '.join(CHOICES[name])}")
    return text


class Config:
    def __init__(self, values: dict[str, Any] | None = None, path: Path | None = None) -> None:
        self.values: dict[str, Any] = dict(values or {})
        self.path = path or paths.config_dir() / "config.toml"
        self.problems: list[str] = []
        self.overrides: dict[str, Any] = {}  # for this run only, stronger than the environment

    @classmethod
    def load(cls, path: Path | None = None) -> Config:
        cfg = cls(path=path)
        try:
            raw = tomllib.loads(cfg.path.read_text("utf-8"))
        except FileNotFoundError:
            return cfg
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
            cfg.problems.append(f"{cfg.path}: {e}")
            return cfg
        for section, items in raw.items():
            if not isinstance(items, dict):
                continue
            for key, value in items.items():
                name = f"{section}.{key}"
                try:
                    cfg.values[name] = _coerce(name, value)
                except ConfigError as e:
                    cfg.problems.append(f"{cfg.path}: {e}")
        return cfg

    def override(self, name: str, value: Any) -> None:
        self.overrides[name] = _coerce(name, value)

    def get(self, name: str) -> Any:
        if name in self.overrides:
            return self.overrides[name]
        env = os.environ.get("AURECON_" + name.upper().replace(".", "_"))
        if env is not None:
            try:
                return _coerce(name, env)
            except ConfigError:
                pass
        default = SETTINGS[name][0]
        return self.values.get(name, default)

    def set(self, name: str, value: Any) -> Any:
        self.values[name] = _coerce(name, value)
        return self.values[name]

    def unset(self, name: str) -> None:
        if name not in SETTINGS:
            raise ConfigError(name)
        self.values.pop(name, None)

    def key(self, service: str) -> str:
        return str(self.get(f"keys.{service}")).strip()

    def save(self) -> None:
        """Written atomically and readable by the owner only: it holds API keys."""
        paths.ensure(self.path.parent)
        sections: dict[str, list[str]] = {}
        for name in SETTINGS:
            if name in self.values:
                section, key = name.split(".", 1)
                # JSON strings, numbers, booleans and flat lists are valid TOML.
                sections.setdefault(section, []).append(f"{key} = {json.dumps(self.values[name], ensure_ascii=False)}")
        body = "# AuRecon settings. See `aurecon config list`.\n"
        body += "".join(f"\n[{s}]\n" + "\n".join(lines) + "\n" for s, lines in sections.items())
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".config-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
