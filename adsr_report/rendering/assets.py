"""Logo, fonts, scripts and branding shared by the report and the dashboard (the files in adsr_report/resources)."""

from __future__ import annotations

import base64
import functools
import importlib.resources
import json
from dataclasses import dataclass

# importlib.resources, not __file__: the resources must also load from a zip application (.pyz).
_RESOURCES = importlib.resources.files("adsr_report") / "resources"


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
            root["company"] or "",
            [a or "" for a in root["address"]],
            root["phone"] or "",
            root["email"] or "",
            root["web"] or ""))


@functools.lru_cache(maxsize=1)
def baseline_css() -> str:
    """The classes that only the baseline report uses (appended to the style sheet of the report)."""
    return text("baseline.css")


#: The scanners that have a module of the dashboard: the key (DashboardRenderer) and whether the module has a style sheet of its own.
DASHBOARD_MODULES = {"ad": False, "baseline": True}


@functools.lru_cache(maxsize=4)
def dashboard_files(kind: str) -> tuple[str, str]:
    """The style sheet and the script of the dashboard of one scanner (kind: "ad" or "baseline"). The style sheet is dashboard.css, then the
    one of the module (dashboard-baseline.css). The script is the export library, then the module of the scanner (dashboard-ad.js,
    dashboard-baseline.js; it registers its hooks), then the common script dashboard.js, which draws the views."""
    if kind not in DASHBOARD_MODULES:
        raise ValueError(f"There is no dashboard module '{kind}'.")
    css = _with_fonts(text("dashboard.css"))
    if DASHBOARD_MODULES[kind]:
        css += "\n" + text(f"dashboard-{kind}.css")
    return css, text("dashboard-export.js") + "\n" + text(f"dashboard-{kind}.js") + "\n" + text("dashboard.js")
