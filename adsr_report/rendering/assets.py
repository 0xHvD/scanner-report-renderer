"""Logo, fonts, scripts and branding shared by the report and the dashboard (the files in adsr_report/resources)."""

from __future__ import annotations

import base64
import functools
import json
from dataclasses import dataclass
from pathlib import Path

_RESOURCES = Path(__file__).resolve().parent.parent / "resources"


def _bytes(name: str) -> bytes:
    path = _RESOURCES / name
    try:
        return path.read_bytes()
    except OSError as ex:
        raise RuntimeError(f"The report resource {name} is missing.") from ex


def text(name: str) -> str:
    """The resource as text; the BOM is dropped and line endings stay as they are."""
    return _bytes(name).decode("utf-8-sig")


def base64_of(name: str) -> str:
    return base64.b64encode(_bytes(name)).decode("ascii")


@dataclass(frozen=True)
class Branding:
    product: str
    company: str
    address: list[str]
    phone: str
    email: str
    web: str


@dataclass(frozen=True)
class Assets:
    css: str
    script: str
    logo: str
    branding: Branding


def _with_fonts(css: str) -> str:
    return css.replace("{{FONT400}}", base64_of("dm-mono-400.woff2")).replace("{{FONT500}}", base64_of("dm-mono-500.woff2"))


@functools.lru_cache(maxsize=1)
def shared() -> Assets:
    root = json.loads(text("branding.json"))
    return Assets(
        _with_fonts(text("report.css")),
        text("report.js"),
        "data:image/png;base64," + base64_of("rtec-logo.png"),
        Branding(
            root["product"] or "AD-Security-Scanner",
            root["company"] or "",
            [a or "" for a in root["address"]],
            root["phone"] or "",
            root["email"] or "",
            root["web"] or ""))


@functools.lru_cache(maxsize=1)
def baseline_css() -> str:
    """The classes that only the baseline report uses (appended to the style sheet of the report)."""
    return text("baseline.css")


@functools.lru_cache(maxsize=1)
def baseline_dashboard_files() -> tuple[str, str]:
    """The style sheet and the script of the baseline dashboard: the look and the export library of the dashboard, then the parts of the baseline."""
    css = _with_fonts(text("dashboard.css")) + "\n" + text("baseline-dashboard.css")
    return css, text("dashboard-export.js") + "\n" + text("baseline-dashboard.js")


@functools.lru_cache(maxsize=1)
def dashboard_files() -> tuple[str, str]:
    """The style sheet and the script (export library first) of the dashboard."""
    return _with_fonts(text("dashboard.css")), text("dashboard-export.js") + "\n" + text("dashboard.js")
