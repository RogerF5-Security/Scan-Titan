"""Keep the headless browser driven by ZAP out of the user's Downloads folder.

ZAP's DOM XSS rule (40026) and the AJAX spider drive a real Firefox/Chrome.
When that browser navigates to a non-renderable resource (fonts, favicons
served as octet-stream, PDFs, archives) it saves it to the OS Downloads
folder, e.g. ``Lato-Regular(2).ttf`` with
``HostUrl=https://target/...ttf?name=abc#<img src="random.gif" onerror=alert(5397)>``.

Two layers:
  * ``static_asset_regex`` excludes non-HTML static assets of the target from
    the active scan, so the browser never navigates to them.
  * ``DownloadGuard`` snapshots Downloads before ZAP and afterwards moves into
    the run's raw-output folder only the files that are new, were created
    during the ZAP window and whose Mark-of-the-Web (Zone.Identifier) points
    to a scanned host. Files are moved, never deleted; the retention policy
    removes that folder with the rest of the raw outputs the next day.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

# Resources a browser downloads instead of rendering, plus icons/images that
# DOM XSS testing cannot exploit. JS/CSS/JSON stay in scope (they render as text
# and carry real attack surface).
STATIC_ASSET_EXTENSIONS = (
    "ttf", "otf", "woff", "woff2", "eot",
    "ico", "png", "jpg", "jpeg", "gif", "bmp", "webp", "avif", "svg", "tif", "tiff",
    "mp3", "mp4", "m4a", "webm", "ogg", "wav", "avi", "mov", "flv",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "csv", "rtf",
    "zip", "rar", "7z", "gz", "tgz", "tar", "bz2", "xz",
    "exe", "msi", "dmg", "apk", "iso", "bin", "jar",
)

# Windows Known Folder GUID for Downloads.
_DOWNLOADS_GUID = "{374DE290-123F-4565-9164-39C4925E467B}"


def static_asset_regex(origin: str) -> str:
    """Java/Python compatible regex matching static assets under ``origin``."""
    extensions = "|".join(STATIC_ASSET_EXTENSIONS)
    return re.escape(origin.rstrip("/")) + r"/[^?#]*\.(?i:" + extensions + r")(?:[?#].*)?"


def downloads_dir() -> Path | None:
    """Resolve the user's Downloads folder (honours a relocated Known Folder)."""
    if sys.platform == "win32":
        try:
            import winreg

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                raw, _ = winreg.QueryValueEx(key, _DOWNLOADS_GUID)
            candidate = Path(os.path.expandvars(str(raw)))
            if candidate.is_dir():
                return candidate
        except OSError:
            pass
    candidate = Path.home() / "Downloads"
    return candidate if candidate.is_dir() else None


def zone_host_url(path: Path) -> str:
    """Return ``HostUrl`` from the file's Zone.Identifier stream ('' if absent)."""
    if sys.platform != "win32":
        return ""
    try:
        with open(f"{path}:Zone.Identifier", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle.read(8192).splitlines():
                if line.lower().startswith("hosturl="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        return ""
    return ""


def _unique_destination(dest_dir: Path, name: str) -> Path:
    candidate = dest_dir / name
    stem, suffix = Path(name).stem, Path(name).suffix
    index = 1
    while candidate.exists():
        candidate = dest_dir / f"{stem}_{index}{suffix}"
        index += 1
    return candidate


class DownloadGuard:
    """Snapshot Downloads before a browser-driven engine and quarantine its files."""

    def __init__(self, hosts: set[str], folder: Path | None = None) -> None:
        self.hosts = {host.lower().strip("[]") for host in hosts if host}
        self.folder = folder if folder is not None else downloads_dir()
        self.started = time.time()
        self.before: set[str] = set()
        if self.folder is not None:
            try:
                self.before = {entry.name for entry in self.folder.iterdir()}
            except OSError:
                self.folder = None

    def candidates(self) -> list[tuple[Path, str]]:
        """New files created during the window whose MOTW host is a scanned host."""
        if self.folder is None or not self.hosts:
            return []
        found: list[tuple[Path, str]] = []
        try:
            entries = list(self.folder.iterdir())
        except OSError:
            return []
        for entry in entries:
            if entry.name in self.before or not entry.is_file() or entry.is_symlink():
                continue
            try:
                if entry.stat().st_mtime < self.started - 2:
                    continue
            except OSError:
                continue
            host_url = zone_host_url(entry)
            host = (urlsplit(host_url).hostname or "").lower() if host_url else ""
            if host and host in self.hosts:
                found.append((entry, host_url))
        return found

    def quarantine(self, dest_dir: Path) -> list[dict[str, str]]:
        """Move the attributed downloads to ``dest_dir``; never deletes anything."""
        moved: list[dict[str, str]] = []
        for entry, host_url in self.candidates():
            try:
                dest_dir.mkdir(parents=True, exist_ok=True)
                target = _unique_destination(dest_dir, entry.name)
                shutil.move(str(entry), str(target))
            except OSError:
                continue
            moved.append({"file": entry.name, "moved_to": str(target), "host_url": host_url[:300]})
        return moved
