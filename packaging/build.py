#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Builds the packages of AuRecon and the repositories that serve them.

    python packaging/build.py deb termux pacman rpm portable windows wheels
    python packaging/build.py repos --sign KEY
    python packaging/build.py folder --machine x86_64-unknown-linux-musl
    python packaging/build.py system --machine NAME

Every package carries the same folder: AuRecon, the Python libraries it needs
(all of them pure Python, pinned with hashes) and the engine for that machine.
So a package depends on Python alone and works the same on every system.
`folder` writes a folder that works anywhere, `system` one to copy into /.

The same source gives the same bytes: times come from SOURCE_DATE_EPOCH or
from the last commit. Only the standard library is used; `rpm` also needs
rpmbuild, and `repos` uses gpg and createrepo_c when they are asked for.
"""

from __future__ import annotations

import argparse
import base64
import csv
import gzip
import hashlib
import html
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.utils import formatdate
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ROOT / "packaging" / "files"
OWNER = "Aleocrophic <185160235+ZetaGo-Aurum@users.noreply.github.com>"
HOME = "https://github.com/ZetaGo-Aurum/AuRecon"
LICENCE = "GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0"
SUMMARY = "deep reconnaissance for web, network, WiFi, phone and people"
ABOUT = """AuRecon maps a target down to its roots: subdomains, DNS, ports, services,
certificates, technologies, every page, form, parameter, script and API it
can find, exposed files, and what all of that means for security. It also
covers local networks, WiFi, phone numbers, email addresses, user names and
the hidden data in files.

It has a golden terminal interface, a web interface and plain commands, in
twelve languages, and tells you which law applies in a hundred countries.
Use it on systems you own or may test."""
TERMUX = "data/data/com.termux/files/usr"
# What the Windows package brings along, with the hash from python.org's own list.
PYTHON = "3.14.11"
PYTHON_HASH = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"


@dataclass(frozen=True)
class Machine:
    """One build of the engine and what each packaging system calls the machine."""

    engine: str
    deb: str = ""
    pacman: str = ""
    rpm: str = ""
    termux: str = ""
    portable: str = ""
    wheel: str = ""


def linux(arch: str) -> str:
    return f"manylinux_2_17_{arch}.manylinux2014_{arch}.musllinux_1_1_{arch}"


MACHINES = [
    Machine("x86_64-unknown-linux-musl", "amd64", "x86_64", "x86_64", portable="linux-x86_64", wheel=linux("x86_64")),
    Machine("aarch64-unknown-linux-musl", "arm64", "aarch64", "aarch64", portable="linux-aarch64", wheel=linux("aarch64")),
    # ARMv6 code also runs on ARMv7, so one build serves every 32-bit Raspberry Pi.
    Machine("arm-unknown-linux-musleabihf", "armhf", "armv7h", "armv7hl", portable="linux-armv6l", wheel=linux("armv7l") + ".linux_armv6l"),
    Machine("i686-unknown-linux-musl", "i386", "", "i686", portable="linux-i686", wheel=linux("i686")),
    Machine("riscv64gc-unknown-linux-musl", "riscv64", "", "riscv64", portable="linux-riscv64"),
    Machine("aarch64-linux-android", termux="aarch64", wheel="android_24_arm64_v8a"),
    Machine("armv7-linux-androideabi", termux="arm", wheel="android_24_armeabi_v7a"),
    Machine("x86_64-linux-android", termux="x86_64", wheel="android_24_x86_64"),
    Machine("i686-linux-android", termux="i686", wheel="android_24_x86"),
    Machine("universal2-apple-darwin", portable="macos-universal", wheel="macosx_10_13_universal2"),
    Machine("x86_64-pc-windows-gnu", wheel="win_amd64"),
    # No engine: the Python stand-in does the work, slower but complete.
    Machine("", "all", "", "", portable="any"),
]
# Debian machines without an engine of their own get the package for all machines.
OTHER_DEB = ["loong64", "mips64el", "ppc64el", "s390x"]


def version() -> str:
    text = (ROOT / "src/aurecon/__init__.py").read_text("utf-8")
    found = re.search(r'^__version__ = "([^"]+)"', text, re.M)
    assert found
    return found[1]


def epoch() -> int:
    if own := os.environ.get("SOURCE_DATE_EPOCH"):
        return int(own)
    if git := shutil.which("git"):  # a source archive has no history, and a small system no git
        done = subprocess.run([git, "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True, text=True, check=False)
        if done.stdout.strip():
            return int(done.stdout)
    return 1767225600


VERSION, EPOCH = version(), epoch()


# ---- files ------------------------------------------------------------------------


@dataclass
class File:
    """What goes into a package at one path: bytes, or a link to somewhere."""

    data: bytes = b""
    mode: int = 0o644
    link: str = ""


Tree = dict[str, File]


def vendor() -> Tree:
    """The libraries, from PyPI, checked against the hashes in requirements.txt."""
    lock = ROOT / "packaging/requirements.txt"
    store = ROOT / "build" / f"vendor-{hashlib.sha256(lock.read_bytes()).hexdigest()[:12]}"
    if not store.exists():
        store.parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=store.parent) as tmp:
            pip = [shutil.which("uv") or "", "pip"] if shutil.which("uv") else [sys.executable, "-m", "pip"]
            subprocess.run([*pip, "install", "--quiet", "--no-deps", "--only-binary", ":all:", "--require-hashes", "--python-version", "3.10", "--target", tmp + "/lib", "-r", str(lock)], check=True)
            os.rename(tmp + "/lib", store)
    out: Tree = {}
    for path in sorted(store.rglob("*")):
        name = path.relative_to(store).as_posix()
        if path.is_dir() or "__pycache__" in name or name.startswith("bin/") or name.endswith((".pyi", "py.typed", "/RECORD", "/INSTALLER", "/REQUESTED", "/WHEEL", "/direct_url.json", ".lock")):
            continue
        if path.suffix in (".so", ".pyd", ".dylib"):
            raise SystemExit(f"{name} is not pure Python")
        out[name] = File(path.read_bytes())
    return out


def package() -> Tree:
    base = ROOT / "src"
    return {
        p.relative_to(base).as_posix(): File(p.read_bytes())
        for p in sorted((base / "aurecon").rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts and "_bin" not in p.parts and p.suffix != ".pyc"
    }


class Kit:
    """Engines and the parts all packages share, each read once."""

    def __init__(self, engines: Path) -> None:
        self.engines = engines
        self.lib = {**vendor(), **package()}

    def has(self, m: Machine) -> bool:
        return not m.engine or self._engine(m).is_file()

    def _engine(self, m: Machine) -> Path:
        return self.engines / m.engine / ("aurecon-engine.exe" if "windows" in m.engine else "aurecon-engine")

    def app(self, m: Machine) -> Tree:
        """The folder Python runs AuRecon from."""
        if not m.engine:
            return dict(self.lib)
        path = self._engine(m)
        return {**self.lib, f"aurecon/_bin/{path.name}": File(path.read_bytes(), 0o755)}


def under(folder: str, tree: Tree) -> Tree:
    return {f"{folder}/{name}": f for name, f in tree.items()}


def filled(name: str, **values: str) -> bytes:
    text = (FILES / name).read_text("utf-8")
    for key, value in values.items():
        text = text.replace(f"@{key}@", value)
    if left := re.search(r"@[A-Z]+@", text):
        raise SystemExit(f"{name}: nothing for {left[0]}")
    return text.encode()


def zipped(data: bytes) -> bytes:
    return gzip.compress(data, 9, mtime=0)


def documents() -> Tree:
    names = ["README.md", "README.id.md", "LICENSE", "LICENSE-GOLD.md", "NOTICE.md", "CHANGELOG.md"]
    return {"THIRD-PARTY.txt": File((ROOT / "engine/THIRD-PARTY.txt").read_bytes())} | {name: File((ROOT / name).read_bytes()) for name in names}


_generated: Tree = {}


def generated(kit: Kit) -> Tree:
    """Manual pages, shell completions and the menu entry, written by AuRecon itself."""
    if not _generated:
        with tempfile.TemporaryDirectory() as tmp:
            save(kit.lib, Path(tmp) / "lib")
            env = {**os.environ, "AURECON_HOME": tmp + "/home", "PYTHONPATH": tmp + "/lib", "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}

            def ask(*argv: str, lang: str = "en") -> bytes:
                return subprocess.run([sys.executable, *argv], env={**env, "AURECON_LANG": lang}, stdout=subprocess.PIPE, check=True).stdout

            def man(lang: str) -> File:
                return File(zipped(ask(str(ROOT / "packaging/manpage.py"), VERSION, str(EPOCH), lang=lang)))

            others = sorted(path.stem for path in (ROOT / "src/aurecon/lang").glob("*.json") if path.stem != "en")
            with ThreadPoolExecutor(os.cpu_count()) as pool:
                pages = pool.map(man, ["en", *others])
                shells = pool.map(lambda shell: File(ask("-m", "aurecon", "completion", shell)), ("bash", "zsh", "fish"))
                _generated.update(zip(["man/man1/aurecon.1.gz", *(f"man/{code}/man1/aurecon.1.gz" for code in others)], pages, strict=True))
                _generated.update(zip(("bash", "zsh", "fish"), shells, strict=True))
            _generated["desktop"] = File(ask(str(ROOT / "packaging/desktop.py")))
    return _generated


def system(kit: Kit, m: Machine, prefix: str = "usr", zsh: str = "site-functions") -> Tree:
    """How AuRecon lies in a Unix system."""
    share, extra = f"{prefix}/share", generated(kit)
    start = filled("aurecon.py", PYTHON=f"/{prefix}/bin/python3 -I", LIB=f"/{prefix}/lib/aurecon")
    return {
        f"{prefix}/bin/aurecon": File(start, 0o755),
        f"{prefix}/bin/AuRecon": File(link="aurecon"),
        **under(f"{prefix}/lib/aurecon", kit.app(m)),
        **{f"{share}/{name}": page for name, page in extra.items() if name.startswith("man/")},
        f"{share}/bash-completion/completions/aurecon": extra["bash"],
        f"{share}/zsh/{zsh}/_aurecon": extra["zsh"],
        f"{share}/fish/vendor_completions.d/aurecon.fish": extra["fish"],
        **({} if prefix == TERMUX else {
            f"{share}/applications/aurecon.desktop": extra["desktop"],
            f"{share}/icons/hicolor/scalable/apps/aurecon.svg": File((ROOT / "src/aurecon/web/static/icon.svg").read_bytes()),
        }),
    }  # fmt: skip


def save(tree: Tree, folder: Path) -> None:
    for name, f in tree.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if f.link:
            path.symlink_to(f.link)
            continue
        path.write_bytes(f.data)
        path.chmod(f.mode)
        os.utime(path, (EPOCH, EPOCH))


# ---- archives ---------------------------------------------------------------------


def folders(names: Iterator[str]) -> list[str]:
    out: set[str] = set()
    for name in names:
        while "/" in name:
            name = name.rpartition("/")[0]
            out.add(name)
    return sorted(out)


def tar(tree: Tree, start: str = "", root: bool = False) -> bytes:
    """An uncompressed archive owned by root, the same every time."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as t:

        def add(name: str, kind: bytes, mode: int, data: bytes = b"", link: str = "") -> None:
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.mtime, info.size, info.linkname = kind, mode, EPOCH, len(data), link
            info.uname = info.gname = "root"
            t.addfile(info, io.BytesIO(data))

        if root:
            add("./", tarfile.DIRTYPE, 0o755)
        for name in sorted([*folders(iter(tree)), *tree]):
            f = tree.get(name)
            if f is None:
                add(f"{start}{name}/", tarfile.DIRTYPE, 0o755)
            elif f.link:
                add(start + name, tarfile.SYMTYPE, 0o777, link=f.link)
            else:
                add(start + name, tarfile.REGTYPE, f.mode, f.data)
    return buffer.getvalue()


def xz(data: bytes) -> bytes:
    return lzma.compress(data, preset=6)  # 9e is three times slower and saves 4 %


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(f"{path.name}  {len(data) / 1e6:.1f} MB", flush=True)


def ar(members: dict[str, bytes]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members.items():
        out += f"{name:<16}{EPOCH:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode() + data + b"\n" * (len(data) % 2)
    return out


def size(tree: Tree) -> int:
    return sum(len(f.data) for f in tree.values())


# ---- packages ---------------------------------------------------------------------


def deb_file(tree: Tree, arch: str, depends: str, more: str = "") -> bytes:
    about = "\n".join(f" {line}" if line else " ." for line in ABOUT.splitlines())
    control = f"""Package: aurecon
Version: {VERSION}
Architecture: {arch}
Maintainer: {OWNER}
Installed-Size: {size(tree) // 1024}
Depends: {depends}
{more}Provides: AuRecon
Section: net
Priority: optional
Homepage: {HOME}
Description: {SUMMARY}
{about}
"""
    sums = "".join(f"{hashlib.md5(f.data).hexdigest()}  {name}\n" for name, f in sorted(tree.items()) if not f.link)
    head = tar({"control": File(control.encode()), "md5sums": File(sums.encode())}, "./", root=True)
    return ar({"debian-binary": b"2.0\n", "control.tar.xz": xz(head), "data.tar.xz": xz(tar(tree, "./", root=True))})


def each(kit: Kit, name: Callable[[Machine], str], make: Callable[[Machine], object]) -> None:
    """One package per machine, all at once: packing is what takes the time."""
    generated(kit)  # once, before the threads need it
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        list(pool.map(make, [m for m in MACHINES if name(m) and kit.has(m)]))


def deb(kit: Kit, out: Path) -> None:
    def make(m: Machine) -> None:
        tree = system(kit, m, zsh="vendor-completions")
        doc = "usr/share/doc/aurecon"
        docs = documents()
        tree[f"{doc}/copyright"] = File(copyright_file())
        tree[f"{doc}/changelog.gz"] = File(zipped(docs["CHANGELOG.md"].data))
        tree |= {f"{doc}/{n}": docs[n] for n in ("README.md", "README.id.md", "LICENSE-GOLD.md", "NOTICE.md", "THIRD-PARTY.txt")}
        more = "Recommends: ca-certificates, iproute2\nSuggests: chromium, iw, network-manager\n"
        write(out / f"aurecon_{VERSION}_{m.deb}.deb", deb_file(tree, m.deb, "python3 (>= 3.10)", more))

    each(kit, lambda m: m.deb, make)


def copyright_file() -> bytes:
    return f"""Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: AuRecon
Source: {HOME}

Files: *
Copyright: 2026 Aleocrophic
License: GPL-3+ or AuRecon-Gold-1.0
Comment: Libraries and data by others, with their licences, are listed in
 /usr/share/doc/aurecon/NOTICE.md and next to each library in
 /usr/lib/aurecon/*.dist-info.

License: GPL-3+
 On Debian systems the full text of the GNU General Public License version 3
 is in /usr/share/common-licenses/GPL-3.

License: AuRecon-Gold-1.0
 See /usr/share/doc/aurecon/LICENSE-GOLD.md.
""".encode()


def termux(kit: Kit, out: Path) -> None:
    def make(m: Machine) -> None:
        tree = system(kit, m, TERMUX)
        tree |= under(f"{TERMUX}/share/doc/aurecon", {n: f for n, f in documents().items() if n != "CHANGELOG.md"})
        needs, more = "python (>= 3.10), ca-certificates", "Suggests: termux-api\n"
        write(out / f"aurecon_{VERSION}_termux_{m.termux}.deb", deb_file(tree, m.termux, needs, more))

    each(kit, lambda m: m.termux, make)


def pacman_file(tree: Tree, arch: str) -> bytes:
    info = f"""pkgname = aurecon
pkgbase = aurecon
pkgver = {VERSION}-1
pkgdesc = {SUMMARY[0].upper() + SUMMARY[1:]}
url = {HOME}
builddate = {EPOCH}
packager = {OWNER}
size = {size(tree)}
arch = {arch}
license = {LICENCE}
provides = AuRecon
depend = python>=3.10
optdepend = chromium: screenshots
optdepend = iw: WiFi scans
"""
    meta = {".PKGINFO": File(info.encode())}
    lines = ["#mtree", "/set type=file uid=0 gid=0 mode=644"]
    whole = {**meta, **tree}
    for name in [*meta, *sorted([*folders(iter(tree)), *tree])]:
        f, path = whole.get(name), "./" + re.sub(r"[^!-~]|[\\#=]", lambda c: "".join(f"\\{b:03o}" for b in c[0].encode()), name)
        if f is None:
            lines.append(f"{path} time={EPOCH}.0 mode=755 type=dir")
        elif f.link:
            lines.append(f"{path} time={EPOCH}.0 mode=777 type=link link={f.link}")
        else:
            lines.append(f"{path} time={EPOCH}.0 mode={f.mode:o} size={len(f.data)} sha256digest={hashlib.sha256(f.data).hexdigest()}")
    meta[".MTREE"] = File(zipped("\n".join([*lines, ""]).encode()))
    return xz(tar({**meta, **tree}))  # a dot sorts first, so pacman finds the description at once


def licensed(kit: Kit, m: Machine) -> Tree:
    """The files of a system that keeps licences in a folder of their own."""
    docs = documents()
    return {
        **system(kit, m),
        **under("usr/share/doc/aurecon", {n: docs[n] for n in ("README.md", "README.id.md", "NOTICE.md", "THIRD-PARTY.txt")}),
        **under("usr/share/licenses/aurecon", {n: docs[n] for n in ("LICENSE", "LICENSE-GOLD.md")}),
    }


def pacman(kit: Kit, out: Path) -> None:
    each(kit, lambda m: m.pacman, lambda m: write(out / f"aurecon-{VERSION}-1-{m.pacman}.pkg.tar.xz", pacman_file(licensed(kit, m), m.pacman)))


def rpm(kit: Kit, out: Path) -> None:
    def make(m: Machine) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            save(licensed(kit, m), Path(tmp) / "root")
            spec = Path(tmp) / "aurecon.spec"
            spec.write_bytes(filled("aurecon.spec", VERSION=VERSION, SUMMARY=SUMMARY[0].upper() + SUMMARY[1:], LICENCE=LICENCE, HOME=HOME, OWNER=OWNER, ABOUT=ABOUT.replace("%", "%%"), ROOT=f"{tmp}/root"))
            env = {**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)}
            subprocess.run(["rpmbuild", "-bb", "--quiet", "--target", f"{m.rpm}-linux", "--define", f"_topdir {tmp}/top", str(spec)], env=env, check=True)
            for made in Path(tmp, "top/RPMS").rglob("*.rpm"):
                write(out / made.name, made.read_bytes())

    each(kit, lambda m: m.rpm, make)


def anywhere(kit: Kit, m: Machine) -> Tree:
    """A folder that works wherever it lies. Python is all it needs."""
    extra = generated(kit)
    return {
        "bin/aurecon": File(filled("aurecon.py", PYTHON="/usr/bin/env python3", LIB=""), 0o755),
        **under("lib", kit.app(m)),
        "share/man/man1/aurecon.1.gz": extra["man/man1/aurecon.1.gz"],
        "share/bash-completion/completions/aurecon": extra["bash"],
        "share/zsh/site-functions/_aurecon": extra["zsh"],
        "share/fish/vendor_completions.d/aurecon.fish": extra["fish"],
        **documents(),
    }


def portable(kit: Kit, out: Path) -> None:
    each(kit, lambda m: m.portable, lambda m: write(out / f"aurecon-{VERSION}-{m.portable}.tar.gz", zipped(tar(under(f"aurecon-{VERSION}", anywhere(kit, m))))))


def fetch(url: str, name: str, sha256: str) -> bytes:
    path = ROOT / "build" / name
    if not path.exists():
        path.parent.mkdir(exist_ok=True)
        with urllib.request.urlopen(url, timeout=120) as r:
            path.write_bytes(r.read())
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise SystemExit(f"{name}: hash is {hashlib.sha256(data).hexdigest()}, not {sha256}")
    return data


def zip_file(tree: Tree) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, f in sorted(tree.items()):
            info = zipfile.ZipInfo(name, time.gmtime(EPOCH)[:6])
            info.external_attr = (0o100000 | f.mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, f.data)
    return buffer.getvalue()


def windows(kit: Kit, out: Path) -> None:
    """A folder with its own Python, so nothing has to be installed first."""
    m = next(m for m in MACHINES if "windows" in m.engine)
    start = kit.engines / m.engine / "aurecon.exe"
    if not kit.has(m) or not start.is_file():
        return
    raw = fetch(f"https://www.python.org/ftp/python/{PYTHON}/python-{PYTHON}-embed-amd64.zip", f"python-{PYTHON}-embed-amd64.zip", PYTHON_HASH)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        own = {f"python/{i.filename}": File(z.read(i)) for i in z.infolist() if not i.is_dir()}
    short = "python" + "".join(PYTHON.split(".")[:2])
    own[f"python/{short}._pth"] = File(f"{short}.zip\r\n.\r\n..\\lib\r\n".encode())
    tree = {"aurecon.exe": File(start.read_bytes(), 0o755), **own, **under("lib", kit.app(m)), **documents()}
    write(out / f"aurecon-{VERSION}-windows-x86_64.zip", zip_file(under(f"aurecon-{VERSION}", tree)))


def wheels(kit: Kit, out: Path) -> None:
    """The pure wheel from hatchling, then one per machine with the engine inside."""
    out.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)}
    subprocess.run([sys.executable, "-m", "hatchling", "build", "-d", str(out)], cwd=ROOT, env=env, check=True, stdout=subprocess.DEVNULL)
    pure = out / f"aurecon-{VERSION}-py3-none-any.whl"
    with zipfile.ZipFile(pure) as z:
        parts = {i.filename: File(z.read(i)) for i in z.infolist()}
    info = f"aurecon-{VERSION}.dist-info"
    for m in MACHINES:
        if m.engine and m.wheel and kit.has(m):
            engine = kit._engine(m)
            tree = {**parts, f"aurecon/_bin/{engine.name}": File(engine.read_bytes(), 0o755)}
            tags = "".join(f"Tag: py3-none-{tag}\n" for tag in m.wheel.split("."))
            tree[f"{info}/WHEEL"] = File(f"Wheel-Version: 1.0\nGenerator: aurecon packaging\nRoot-Is-Purelib: false\n{tags}".encode())
            rows = io.StringIO()
            record = csv.writer(rows, lineterminator="\n")
            for name, f in sorted(tree.items()):
                if name != f"{info}/RECORD":
                    digest = base64.urlsafe_b64encode(hashlib.sha256(f.data).digest()).rstrip(b"=").decode()
                    record.writerow([name, f"sha256={digest}", len(f.data)])
            record.writerow([f"{info}/RECORD", "", ""])
            tree[f"{info}/RECORD"] = File(rows.getvalue().encode())
            write(out / f"aurecon-{VERSION}-py3-none-{m.wheel}.whl", zip_file(tree))


# ---- repositories -----------------------------------------------------------------


class Signer:
    def __init__(self, key: str) -> None:
        self.key = key
        known = subprocess.run(["gpg", "--batch", "--with-colons", "--fingerprint", "--list-secret-keys", key], capture_output=True, text=True, check=True).stdout
        self.fingerprint = next(line.split(":")[9] for line in known.splitlines() if line.startswith("fpr:"))

    def __call__(self, path: Path, *how: str) -> None:
        subprocess.run(["gpg", "--batch", "--yes", "--local-user", self.key, "--digest-algo", "SHA256", *how, str(path)], check=True)


def read_control(path: Path) -> str:
    raw = path.read_bytes()
    at = 8
    while at < len(raw):
        name, length = raw[at : at + 16].decode().strip(), int(raw[at + 48 : at + 58])
        if name == "control.tar.xz":
            with tarfile.open(fileobj=io.BytesIO(lzma.decompress(raw[at + 60 : at + 60 + length]))) as t:
                member = t.extractfile("./control")
                assert member
                return member.read().decode()
        at += 60 + length + length % 2
    raise SystemExit(f"{path}: no control file")


def architecture(path: Path) -> str:
    found = re.search(r"^Architecture: (.+)$", read_control(path), re.M)
    assert found
    return found[1]


def apt(folder: Path, packages: dict[str, list[Path]], sign: Signer | None) -> None:
    """A Debian repository: `packages` says which files each machine sees.

    Its list `stable` exists only with a signature, the list `unsigned` always: apt no longer
    updates from a list that had no signature and suddenly has one by a key it does not know.
    """
    index: dict[str, bytes] = {}
    for arch, files in sorted(packages.items()):
        text = ""
        for path in files:
            pool = folder / "pool" / path.name
            pool.parent.mkdir(parents=True, exist_ok=True)
            if not pool.exists():
                shutil.copyfile(path, pool)
            data = path.read_bytes()
            text += read_control(path) + f"Filename: pool/{path.name}\nSize: {len(data)}\nMD5sum: {hashlib.md5(data).hexdigest()}\nSHA256: {hashlib.sha256(data).hexdigest()}\n\n"
        base = f"main/binary-{arch}/Packages"
        index |= {base: text.encode(), base + ".gz": zipped(text.encode()), base + ".xz": xz(text.encode())}
    for suite in ("unsigned", "stable") if sign else ("unsigned",):
        dists = folder / "dists" / suite
        for name, data in index.items():
            (dists / name).parent.mkdir(parents=True, exist_ok=True)
            (dists / name).write_bytes(data)
        lines = [
            "Origin: AuRecon", "Label: AuRecon", f"Suite: {suite}", f"Codename: {suite}", f"Version: {VERSION}", f"Date: {formatdate(EPOCH, usegmt=True).replace('GMT', 'UTC')}",
            f"Architectures: {' '.join(sorted(packages))}", "Components: main", f"Description: AuRecon, {SUMMARY}",
        ]  # fmt: skip
        for title, make in (("MD5Sum", hashlib.md5), ("SHA256", hashlib.sha256)):
            lines += [f"{title}:", *(f" {make(data).hexdigest()} {len(data)} {name}" for name, data in index.items())]
        release = dists / "Release"
        release.write_text("\n".join([*lines, ""]))
        if sign and suite == "stable":
            sign(release, "--output", str(dists / "InRelease"), "--clearsign")
            sign(release, "--output", str(dists / "Release.gpg"), "--armor", "--detach-sign")


def arch_repo(folder: Path, files: list[Path], sign: Signer | None) -> None:
    for path in files:
        arch = path.name.removesuffix(".pkg.tar.xz").rpartition("-")[2]
        here = folder / arch
        here.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, here / path.name)
        data = path.read_bytes()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as t:
            member = t.extractfile(".PKGINFO")
            assert member
            pairs = [line.split(" = ", 1) for line in member.read().decode().splitlines() if " = " in line]
        have: dict[str, list[str]] = {}
        for key, value in pairs:
            have.setdefault(key, []).append(value)
        fields = {
            "FILENAME": [path.name], "NAME": have["pkgname"], "BASE": have["pkgbase"], "VERSION": have["pkgver"], "DESC": have["pkgdesc"], "CSIZE": [str(len(data))], "ISIZE": have["size"],
            "SHA256SUM": [hashlib.sha256(data).hexdigest()], "URL": have["url"], "LICENSE": have["license"], "ARCH": have["arch"], "BUILDDATE": have["builddate"], "PACKAGER": have["packager"],
            "PROVIDES": have["provides"], "DEPENDS": have["depend"], "OPTDEPENDS": have["optdepend"],
        }  # fmt: skip
        if sign:
            sign(here / path.name, "--detach-sign", "--no-armor")
            fields["PGPSIG"] = [base64.b64encode((here / f"{path.name}.sig").read_bytes()).decode()]
        desc = "".join(f"%{key}%\n" + "\n".join(values) + "\n\n" for key, values in fields.items())
        book = zipped(tar({f"aurecon-{VERSION}-1/desc": File(desc.encode())}))
        for name in ("aurecon.db", "aurecon.db.tar.gz"):  # GitHub Pages serves no links
            (here / name).write_bytes(book)
            if sign:
                sign(here / name, "--detach-sign", "--no-armor")


def rpm_repo(folder: Path, files: list[Path], sign: Signer | None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for path in files:
        shutil.copyfile(path, folder / path.name)
    subprocess.run(["createrepo_c", "--quiet", "--set-timestamp-to-revision", "--revision", str(EPOCH), str(folder)], check=True)
    if sign:
        sign(folder / "repodata/repomd.xml", "--armor", "--detach-sign")


def repos(dist: Path, out: Path, site: str, key: str) -> None:
    """Everything GitHub Pages serves: repositories, installers and a front page."""
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    sign = Signer(key) if key else None
    debs = {architecture(p): p for p in sorted(dist.glob(f"aurecon_{VERSION}_*.deb")) if "_termux_" not in p.name}
    if debs:
        everywhere = debs.pop("all", None)
        apt(out / "apt", {**{a: [p] for a, p in debs.items()}, **({a: [everywhere] for a in OTHER_DEB} if everywhere else {})}, sign)
    phones = {architecture(p): [p] for p in sorted(dist.glob(f"aurecon_{VERSION}_termux_*.deb"))}
    if phones:
        apt(out / "termux", phones, sign)
    if found := sorted(dist.glob(f"aurecon-{VERSION}-1-*.pkg.tar.xz")):
        arch_repo(out / "arch", found, sign)
    if found := sorted(dist.glob(f"aurecon-{VERSION}-1.*.rpm")):
        rpm_repo(out / "rpm", found, sign)
        gpg = f"repo_gpgcheck=1\ngpgkey={site}/aurecon.asc" if sign else "repo_gpgcheck=0"
        (out / "rpm/aurecon.repo").write_text(f"[aurecon]\nname=AuRecon\nbaseurl={site}/rpm\nenabled=1\ngpgcheck=0\n{gpg}\n")
    if sign:
        for name, armor in (("aurecon.gpg", []), ("aurecon.asc", ["--armor"])):
            with (out / name).open("wb") as f:
                subprocess.run(["gpg", "--batch", *armor, "--export", key], stdout=f, check=True)
    for name in ("install.sh", "install.ps1"):
        text = (ROOT / name).read_text("utf-8")
        (out / name).write_text(text, "utf-8", newline="\n")
    words = json.dumps(json.loads((FILES / "front.json").read_text("utf-8")), ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    (out / "index.html").write_bytes(filled("index.html", **by_hand(site, sign.fingerprint if sign else ""), WORDS=words, VERSION=VERSION, SITE=site, HOME=HOME))
    (out / "icon.svg").write_bytes((ROOT / "src/aurecon/web/static/icon.svg").read_bytes())
    (out / "version.txt").write_text(f"{VERSION}\n{'signed' if sign else 'unsigned'}\n")
    (out / ".nojekyll").write_text("")
    if zips := sorted(dist.glob(f"aurecon-{VERSION}-windows-x86_64.zip")):
        (out / "aurecon.json").write_text(json.dumps(scoop(zips[0]), indent=4) + "\n")
    print(f"{out}: {sum(p.stat().st_size for p in out.rglob('*') if p.is_file()) / 1e6:.0f} MB, {'signed by ' + key if key else 'not signed'}")


def by_hand(site: str, fingerprint: str) -> dict[str, str]:
    """The commands on the front page that depend on whether there is a signature."""
    if fingerprint:
        key = "/etc/apt/keyrings/aurecon.gpg"
        trust = ["sudo install -d /etc/apt/keyrings", f"sudo curl -fsSLo {key} {site}/aurecon.gpg"], f"signed-by={key}"
        phone = [f"mkdir -p $PREFIX{key.rpartition('/')[0]} $PREFIX/etc/apt/sources.list.d", f"curl -fsSLo $PREFIX{key} {site}/aurecon.gpg"], f"signed-by=$PREFIX{key}"
        suite = "stable"
        arch = [f"curl -fsSLO {site}/aurecon.asc", "sudo pacman-key --add aurecon.asc", f"sudo pacman-key --lsign-key {fingerprint}"], "Required DatabaseOptional"
    else:
        trust = [], "trusted=yes"
        phone = ["mkdir -p $PREFIX/etc/apt/sources.list.d"], "trusted=yes"
        suite = "unsigned"
        arch = [], "Never"
    steps = {
        "APT": [
            *trust[0], f'echo "deb [{trust[1]}] {site}/apt {suite} main" | sudo tee /etc/apt/sources.list.d/aurecon.list', "sudo apt update", "sudo apt install aurecon",
        ],
        "PKG": [
            *phone[0], f'echo "deb [{phone[1]}] {site}/termux {suite} main" > $PREFIX/etc/apt/sources.list.d/aurecon.list', "pkg update", "pkg install aurecon",
        ],
        "PACMAN": [
            *arch[0], f"printf '\\n[aurecon]\\nSigLevel = {arch[1]}\\nServer = {site}/arch/$arch\\n' | sudo tee -a /etc/pacman.conf", "sudo pacman -Syu aurecon",
        ],
    }  # fmt: skip
    return {name: html.escape("\n".join(lines), quote=False) for name, lines in steps.items()}


def scoop(path: Path) -> dict[str, object]:
    return {
        "version": VERSION, "description": SUMMARY[0].upper() + SUMMARY[1:], "homepage": HOME, "license": LICENCE,
        "architecture": {"64bit": {"url": f"{HOME}/releases/download/v{VERSION}/{path.name}", "hash": hashlib.sha256(path.read_bytes()).hexdigest()}},
        "extract_dir": f"aurecon-{VERSION}", "bin": "aurecon.exe",
        "checkver": "github", "autoupdate": {"architecture": {"64bit": {"url": f"{HOME}/releases/download/v$version/aurecon-$version-windows-x86_64.zip"}}, "extract_dir": "aurecon-$version"},
    }  # fmt: skip


def sums(dist: Path) -> None:
    names = sorted(p for p in dist.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (dist / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in names))


WAYS: dict[str, Callable[[Kit, Path], None]] = {"deb": deb, "termux": termux, "pacman": pacman, "rpm": rpm, "portable": portable, "windows": windows, "wheels": wheels}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", nargs="+", choices=[*WAYS, "folder", "system", "repos"], metavar="WHAT", help=f"any of: {', '.join([*WAYS, 'folder', 'system', 'repos'])}")
    p.add_argument("--engines", type=Path, default=ROOT / "build/engines", help="folder with TARGET/aurecon-engine (default: build/engines)")
    p.add_argument("--dist", type=Path, default=ROOT / "dist", help="where packages go (default: dist)")
    p.add_argument("--public", type=Path, default=ROOT / "public", help="where repositories go (default: public)")
    p.add_argument("--site", default="https://zetago-aurum.github.io/AuRecon", help="address the repositories are served from")
    p.add_argument("--sign", default="", metavar="KEY", help="gpg key for the repositories")
    p.add_argument("--machine", default="", help="for `folder` and `system`: whose engine to put in, a name in --engines")
    o = p.parse_args()
    kit = Kit(o.engines) if set(o.what) - {"repos"} else None
    for what in o.what:
        if what == "repos":
            repos(o.dist, o.public, o.site.rstrip("/"), o.sign)
            continue
        assert kit
        if what == "folder":  # what `portable` packs, ready to use
            save(anywhere(kit, Machine(o.machine)), o.dist / "folder")
        elif what == "system":  # for people who write packages of their own
            save({**system(kit, Machine(o.machine)), **under("usr/share/licenses/aurecon", documents())}, o.dist / "system")
        else:
            WAYS[what](kit, o.dist)
    if kit and not {"folder", "system"} & set(o.what):
        sums(o.dist)


if __name__ == "__main__":
    main()
