"""The parts of the report that only the Baseline-Security Scanner has: how the settings are implemented (Group Policy, local policy, MDM, local
setting, Windows default), the sources on the computer, the work packages by Group Policy object with their phases and the course of the score,
the expected and actual value of a setting and the entries of the technical appendix (source of the value, implementation, explanation). Reads
items[].setting and scannerData of the Baseline-Security Scanner (see $defs/baselineSetting of the schema). The labels of the kinds of
implementation and the meaning of the values come from reportContent."""

from __future__ import annotations

import re
from typing import Any, Optional, Sequence

from ..model.document import Area, DisplayStatus, Item
from . import assets as _assets
from .report import Module, blank
from .text import esc

#: Settings listed under a work package in the report; the rest is in the technical appendix.
PACKAGE_ROWS = 12

#: The kinds of implementation in the order of the documents, with the key of scannerData.summary.byImplementation and the CSS class of the badge.
KINDS: tuple[tuple[str, str, str], ...] = (
    ("GroupPolicy", "groupPolicy", "gp"),
    ("LocalPolicy", "localPolicy", "lp"),
    ("Mdm", "mdm", "mdm"),
    ("LocalSetting", "localSetting", "ls"),
    ("Default", "default", "df"),
    ("Unknown", "unknown", "uk"),
)
_CSS = {kind: css for kind, _, css in KINDS}


def _obj(e: Any, key: str) -> dict:
    v = e.get(key) if isinstance(e, dict) else None
    return v if isinstance(v, dict) else {}


def _str(e: Any, key: str) -> str:
    v = e.get(key) if isinstance(e, dict) else None
    return v if isinstance(v, str) else ""


def _int(e: Any, key: str) -> int:
    v = e.get(key) if isinstance(e, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _natural(text: str) -> tuple:
    return tuple((0, int(part)) if part.isdigit() else (1, part.lower()) for part in re.split(r"(\d+)", text) if part)


def setting(item: Item) -> dict:
    return item.data if isinstance(item.data, dict) else {}


def implementation(item: Item) -> Optional[dict]:
    v = setting(item).get("implementation")
    return v if isinstance(v, dict) else None


class BaselineModule(Module):
    plan_before_areas = True
    group_by_status = True
    appendix_by_area = True
    area_ids = False
    noun = ("Einstellung", "Einstellungen", "setting", "settings")
    area_header = ("Bereich", "Area")
    overview_title = ("Bereiche im Überblick", "Areas at a glance")
    item_header = ("Einstellung", "Setting")
    top_caption = ("Wichtigste Abweichungen", "Main deviations")
    top_rows = 7
    identifiers_title = ("Kennungen der Einstellungen", "Setting identifiers")
    score_caption = ("Konformität (gewichtet)", "Conformity (weighted)")
    index_header = ("Erfüllt", "Met")

    def __init__(self, b) -> None:
        super().__init__(b)
        self.css = _assets.baseline_css()
        sd = self.doc.scanner_data
        self.sd = sd if isinstance(sd, dict) else {}
        self.has_impl = any(implementation(i) is not None for i in self.doc.items)

    def title(self, item: Item) -> str:
        """The title in the language of the file when the scanner translated it (explanation.title), else the title of the catalog."""
        ex = _obj(setting(item), "explanation")
        return _str(ex, "title") if _str(ex, "title").strip() else item.title

    def sort_key(self, item: Item) -> tuple:
        return (DisplayStatus.rank(item.display_status), -item.severity_rank, _natural(item.id))

    def area_shown(self, area: Area) -> bool:
        return bool(area.item_ids)

    def area_code(self, area: Area) -> str:
        return _str(_obj(self.sd, "baseline"), "id")

    def closing_line(self) -> str:
        return _str(_obj(self.sd, "baseline"), "name") or self.doc.profile_title

    # ------------------------------------------------------------------ labels of the scanner

    def impl_label(self, kind: str) -> str:
        return (self.doc.content.implementation_kinds.get(kind) or (kind, ""))[0] or kind

    def impl_text(self, kind: str) -> str:
        return (self.doc.content.implementation_kinds.get(kind) or ("", ""))[1]

    def badge(self, kind: Optional[str]) -> str:
        if not kind:
            return ""
        return f'<span class="impl {_CSS.get(kind, "uk")}" title="{esc(self.impl_text(kind))}">{esc(self.impl_label(kind))}</span>'

    def impl_line(self, impl: Optional[dict]) -> str:
        """The badge, the Group Policy object (or the policy that is overridden) and whether the attribution is confirmed or inferred."""
        if impl is None:
            return ""
        b = self.b
        by = ""
        layer = _obj(impl, "layer")
        overridden = [o for o in impl.get("overridden", []) if isinstance(o, dict)] if isinstance(impl.get("overridden"), list) else []
        if layer:
            by = f'<span class="by">{esc(_str(layer, "name"))}</span>'
        elif overridden:
            first = overridden[0]
            by = f'<span class="by">{esc(b.l("Richtlinie", "policy"))} „{esc(_str(_obj(first, "layer"), "name"))}“ → {esc(_str(first, "value"))}</span>'
        confidence = _str(impl, "confidence")
        inferred = f'<span class="inf">{esc(b.l("abgeleitet", "inferred"))}</span>' if confidence != "confirmed" else ""
        return f'<div class="impl-line">{self.badge(_str(impl, "kind"))}{by}{inferred}</div>'

    # ------------------------------------------------------------------ cover and summary

    def cover_rows(self) -> list[tuple[str, str]]:
        b = self.b
        host = _obj(self.sd, "host")
        os_ = _obj(self.sd, "os")
        caption = _str(os_, "caption")
        role = _str(host, "role")
        return [
            (b.l("Rechner", "Computer"), _str(host, "name") or self.doc.target.name),
            (b.l("Domäne", "Domain"), _str(host, "domain") if host.get("joined") is True and _str(host, "domain") else b.l("Arbeitsgruppe", "Workgroup")),
            (b.l("System", "System"), f"{caption} ({_str(os_, 'build')})".strip() if caption else _str(os_, "family")),
            (b.l("Rolle", "Role"), self.doc.content.roles.get(role) or role),
            ("Baseline", self.doc.content.baseline_label or _str(_obj(self.sd, "baseline"), "name")),
        ]

    def kpis(self) -> list[tuple[str, object, str]]:
        b = self.b
        s = _obj(self.sd, "summary")
        high = _int(_obj(s, "deviatesBySeverity"), "high")
        deviates = _int(s, "deviates")
        return [
            (b.l("Einstellungen", "Settings"), _int(s, "total") or self.doc.rating.counts.get("total", 0), ""),
            (b.l("Bewertet", "Assessed"), _int(s, "assessed"), ""),
            (b.l("Erfüllt", "Met"), self.doc.rating.counts.get(DisplayStatus.PASS, 0), ""),
            (b.l("Abweichungen", "Deviations"), deviates, "crit" if high > 0 else ""),
            (b.l("Davon hoch", "of them high"), high, "crit" if high > 0 else ""),
            (b.l("Nicht konfiguriert", "Not configured"), _int(s, "notConfigured"), ""),
        ]

    def summary_left(self) -> str:
        b = self.b
        out = ["<div>"]
        by = _obj(_obj(self.sd, "summary"), "byImplementation")
        if self.has_impl and by:
            out.append(self._distribution(by))
        weakest = sorted((a for a in self.doc.areas if a.score is not None), key=lambda a: (a.score, a.title))[:5]
        out.append('<table class="data-table tight"><caption class="subhead" style="caption-side:top;text-align:left">' +
                   esc(b.l("Am schwächsten erfüllte Bereiche", "Areas with the lowest conformity")) + "</caption><tbody>")
        for area in weakest:
            out.append(f'<tr><td>{esc(area.title)}</td><td style="width:34mm"><span class="bar" style="display:block"><i style="width:{area.score}%"></i></span>'
                       f'</td><td class="num">{area.score} %</td></tr>')
        out.append("</tbody></table></div>")
        return "".join(out)

    def _distribution(self, by: dict) -> str:
        total = sum(_int(by, key) for _, key, _ in KINDS) or 1
        bar = "".join(f'<i class="{css}" style="width:{100 * _int(by, key) / total:.2f}%" title="{esc(self.impl_label(kind))}: {_int(by, key)}"></i>'
                      for kind, key, css in KINDS if _int(by, key) > 0)
        legend = "".join(f"<span>{self.badge(kind)} {_int(by, key)}</span> " for kind, key, _ in KINDS if _int(by, key) > 0)
        return (f'<div class="subhead" style="margin-top:0">{esc(self.b.l("Wie die Einstellungen umgesetzt sind", "How the settings are implemented"))}</div>'
                f'<div class="dist">{bar}</div><div class="counter-legend">{legend}</div>')

    # ------------------------------------------------------------------ implementation

    def extra_chapter_count(self) -> int:
        return 1 if self.has_impl else 0

    def extra_chapters(self) -> None:
        if not self.has_impl:
            return
        b = self.b
        l = b.l
        by = _obj(_obj(self.sd, "summary"), "byImplementation")
        total = sum(_int(by, key) for _, key, _ in KINDS)
        b.begin_chapter(l("Umsetzung", "Implementation"))
        if self.doc.content.implementation_lead:
            b.w('<p class="lead">', esc(self.doc.content.implementation_lead), "</p>")
        if total > 0:
            b.w(self._distribution(by))
            b.w('<table class="data-table"><thead><tr><th>', l("Umsetzung", "Implementation"), '</th><th class="num">', l("Einstellungen", "Settings"),
                '</th><th class="num">%</th><th>', l("Bedeutung", "Meaning"), "</th></tr></thead><tbody>")
            for kind, key, _ in KINDS:
                n = _int(by, key)
                if n == 0:
                    continue
                b.w("<tr><td>", self.badge(kind), '</td><td class="num">', n, '</td><td class="num">', f"{round(100 * n / total)}",
                    "</td><td>", esc(self.impl_text(kind)), "</td></tr>")
            b.w("</tbody></table>")

        pol = _obj(self.sd, "policy")
        if pol:
            gpos = [g for g in pol.get("appliedGpos", []) if isinstance(g, dict)] if isinstance(pol.get("appliedGpos"), list) else []
            local_gpo = _obj(pol, "localGpo")
            mdm = _obj(pol, "mdm")
            b.w('<div class="cols-2"><div class="box"><div class="t">', l("Quellen auf dem Rechner", "Sources on the computer"), "</div>")
            b.w('<table class="data-table tight"><tbody>')

            def row(key: str, value: str) -> None:
                b.w("<tr><td>", esc(key), "</td><td>", esc(value), "</td></tr>")

            sec = _str(pol, "securityPolicy")
            row(l("Domänenmitglied", "Domain member"), l("ja", "yes") if pol.get("domainJoined") is True else l("nein", "no"))
            row(l("Angewendete Gruppenrichtlinien", "Applied Group Policy objects"), str(len(gpos)))
            row(l("Lokale Gruppenrichtlinie", "Local Group Policy"),
                (l(f"vorhanden ({_int(local_gpo, 'settings')} Einstellungen)", f"present ({_int(local_gpo, 'settings')} settings)")
                 if local_gpo.get("present") is True else l("keine", "none")))
            row(l("Sicherheitsrichtlinie", "Security policy"), self.doc.content.security_policy.get(sec) or sec)
            row("MDM", (l("eingeschrieben", "enrolled") + (f" ({_str(mdm, 'provider')})" if _str(mdm, "provider") else ""))
                if mdm.get("enrolled") is True else l("nicht eingeschrieben", "not enrolled"))
            complete = pol.get("complete") is True and pol.get("readable") is True
            row(l("Quellen vollständig gelesen", "Sources read completely"), l("ja", "yes") if complete else l("nein", "no"))
            b.w("</tbody></table>")
            if not complete:
                limit = self.doc.limitation("policySourcesIncomplete")
                problem = _str(pol, "problem")
                b.w('<div class="warn-box">', esc(limit.text if limit else ""), (" " + esc(problem)) if problem else "", "</div>")
            b.w("</div>")
            b.w('<div class="box"><div class="t">', l("Angewendete Gruppenrichtlinien (stärkste zuerst)", "Applied Group Policy objects (strongest first)"), "</div>")
            if gpos:
                b.w('<table class="data-table tight"><thead><tr><th>#</th><th>', l("Name", "Name"), "</th><th>", l("Verknüpft mit", "Linked to"),
                    '</th><th class="num">', l("Einstellungen", "Settings"), "</th></tr></thead><tbody>")
                for g in gpos:
                    layer = _obj(g, "layer")
                    b.w('<tr><td class="num">', _int(layer, "precedence"), "</td><td>", esc(_str(layer, "name")), '</td><td class="mono">',
                        esc(_str(layer, "link") or "–"), '</td><td class="num">', _int(g, "settings"), "</td></tr>")
                b.w("</tbody></table>")
            else:
                b.w("<p>", esc(l("Keine Gruppenrichtlinie der Domäne angewendet.", "No Group Policy object of the domain is applied.")), "</p>")
            b.w("</div></div>")

        for note in self.doc.notes:
            b.w('<p class="hint">', esc(note.text), "</p>")
        b.end_chapter()

    # ------------------------------------------------------------------ rows

    def _values(self, item: Item) -> str:
        s = setting(item)
        b = self.b
        return ('<p class="vals">' + esc(b.l("Soll", "Expected")) + ": <b>" + esc(_str(s, "expected")) + "</b> · " + esc(b.l("Ist", "Actual")) +
                ": <b>" + esc(_str(s, "actual") or "–") + "</b></p>")

    def row_body(self, item: Item, compact: bool) -> None:
        b = self.b
        impl = implementation(item)
        if compact:
            if impl is not None:
                b.w(self.impl_line(impl))
            return
        b.w(self._values(item))
        b.w(self.impl_line(impl))
        note = _str(setting(item), "note")
        if not blank(note):
            b.w('<div class="note"><span class="k">', esc(b.l("Hinweis", "Note")), '</span><div class="md">', esc(note), "</div></div>")

    # ------------------------------------------------------------------ action plan

    def plan_body(self) -> None:
        b = self.b
        l = b.l
        number = 0
        for phase in self.doc.plan.phases:
            if not phase.packages:
                continue
            head = [f"{l('Phase', 'Phase')} {phase.number}", phase.title]
            if phase.when:
                head.append(phase.when)
            b.w('<div class="phase-head"><span>', esc(" · ".join(x for x in head if x)), "</span>")
            if phase.score_after is not None:
                b.w('<span class="num">', esc(l("Konformität danach", "Conformity after")), " ", phase.score_after, " %</span>")
            b.w("</div>")
            for package in phase.packages:
                number += 1
                items = sorted((i for i in (self.doc.item(x) for x in package.item_ids) if i is not None),
                               key=lambda i: (-i.severity_rank, _natural(i.id)))
                gpo = package.gpo or {}
                kind = _package_kind(package.id)
                b.w('<div class="pkg"><div class="pkg-head"><span class="no">', number, "</span><span><h3>", esc(package.title), '</h3><span class="goal">',
                    esc(package.goal), "</span>")
                if _str(gpo, "link"):
                    b.w('<span class="link">', esc(_str(gpo, "link")), "</span>")
                b.w('</span><span class="num">', self.badge(kind) if kind else "", "</span>")
                high = sum(1 for i in items if i.severity == "high")
                medium = sum(1 for i in items if i.severity == "medium")
                low = sum(1 for i in items if i.severity == "low")
                course = ""
                if package.score_before is not None and package.score_after is not None:
                    course = f"<br>{package.score_before} → {package.score_after} %"
                b.w('<span class="num">', esc(b.p(len(items), "1 Einstellung", "{n} Einstellungen", "1 setting", "{n} settings")), "<br>",
                    f"{high} {esc(l('hoch', 'high'))} · {medium} {esc(l('mittel', 'medium'))} · {low} {esc(l('niedrig', 'low'))}", course, "</span></div><ul>")
                for i in items[:PACKAGE_ROWS]:
                    s = setting(i)
                    b.w('<li><span class="i">', esc(i.id), "</span><span>", esc(self.title(i)), '</span><span class="v">',
                        esc(f"{l('Soll', 'Expected')}: {_str(s, 'expected')} · {l('Ist', 'Actual')}: {_str(s, 'actual')}"), "</span></li>")
                b.w("</ul>")
                if len(items) > PACKAGE_ROWS:
                    b.w('<div class="more">', esc(b.p(len(items) - PACKAGE_ROWS, "… 1 weitere Einstellung im technischen Anhang", "… {n} weitere Einstellungen im technischen Anhang",
                                                      "… 1 more setting in the technical appendix", "… {n} more settings in the technical appendix")), "</div>")
                b.w("</div>")

    # ------------------------------------------------------------------ method

    def method_extra(self) -> None:
        b = self.b
        l = b.l
        collectors = [c for c in self.sd.get("collectors", []) if isinstance(c, dict)] if isinstance(self.sd.get("collectors"), list) else []
        if collectors:
            b.w('<div class="box ids"><div class="t">', l("Gelesene Werte je Datensammler", "Values read per collector"), '</div><table class="data-table tight"><thead><tr><th>',
                l("Datensammler", "Collector"), '</th><th class="num">', l("gelesen", "read"), '</th><th class="num">', l("nicht gefunden", "not found"),
                '</th><th class="num">', l("fehlgeschlagen", "failed"), "</th></tr></thead><tbody>")
            for c in collectors:
                b.w("<tr><td>", esc(_str(c, "collector")), '</td><td class="num">', _int(c, "read"), '</td><td class="num">', _int(c, "notFound"),
                    '</td><td class="num">', _int(c, "failed"), "</td></tr>")
            b.w("</tbody></table></div>")

    # ------------------------------------------------------------------ appendix

    _LISTED = (DisplayStatus.FAIL, DisplayStatus.ACCEPTED, DisplayStatus.NOT_ASSESSABLE, DisplayStatus.MANUAL)

    def appendix_items(self) -> list[Item]:
        return [i for i in sorted(self.doc.items, key=self.sort_key) if i.display_status in self._LISTED]

    def appendix_scope(self, items: Sequence[Item]) -> str:
        b = self.b
        if not items:
            return self.doc.content.no_open_items
        return b.l("Für jede offene, akzeptierte, nicht bewertbare und manuell zu prüfende Einstellung, geordnet nach Bereich: Soll- und Istwert, Quelle des "
                   "Werts, Umsetzung, Erläuterung und Empfehlung.",
                   "For every open, accepted, not assessable and manual setting, ordered by area: expected and actual value, source of the value, "
                   "implementation, explanation and recommendation.")

    def appendix_entry(self, item: Item) -> None:
        b = self.b
        l = b.l
        s = setting(item)
        profile = _str(s, "profile")
        b.w('<div class="row ax"><div class="id">', esc(item.id), ("<br>" + esc(profile)) if profile else "", '</div><div><span class="sq ',
            item.display_status, '"></span></div><div><h4>', esc(self.title(item)), "</h4>")
        b.w(self._values(item))
        source = _obj(s, "source")
        note = _str(s, "note")
        if source:
            src = " · ".join(x for x in (_str(source, "collector"), _str(source, "path"), _str(source, "name"), _str(source, "type")) if x)
            b.w('<div class="k">', l("Quelle des Werts", "Source of the value"), '</div><div class="src">', esc(src), "</div>")
            if _str(source, "note") and _str(source, "note") != note:
                b.w('<div class="src">', esc(_str(source, "note")), "</div>")
        impl = implementation(item)
        if impl is not None:
            b.w('<div class="k">', l("Umsetzung", "Implementation"), "</div>", self.impl_line(impl))
            basis = _str(impl, "basis")
            b.w('<p class="t">', esc(self.doc.content.basis.get(basis) or basis), "</p>")
            layer = _obj(impl, "layer")
            if layer:
                link = f" · {_str(layer, 'link')}" if _str(layer, "link") else ""
                b.w('<div class="src">', esc(f"{_str(layer, 'name')}{link} · {l('Rang', 'precedence')} {_int(layer, 'precedence')}"), "</div>")
            for o in (x for x in impl.get("overridden", []) if isinstance(x, dict)):
                b.w('<div class="ov">', esc(f"{l('Weitere Quelle mit anderem Wert', 'Another source with a different value')}: {_str(_obj(o, 'layer'), 'name')} → {_str(o, 'value')}"), "</div>")
            if _str(impl, "note"):
                b.w('<div class="ov">', esc(_str(impl, "note")), "</div>")
        ex = _obj(s, "explanation")
        for key, text in ((l("Beschreibung", "Description"), _str(ex, "description")), (l("Warum", "Why"), _str(ex, "why")), (l("Auswirkung", "Impact"), _str(ex, "impact"))):
            if not blank(text):
                b.w('<div class="k">', esc(key), '</div><p class="t">', esc(text), "</p>")
        if not blank(note):
            b.w('<div class="k">', l("Hinweis", "Note"), '</div><p class="t">', esc(note), "</p>")
        b.w('</div><div class="rec"><span class="lbl">', b.status_and_severity(item), "</span>")
        if item.recommendation:
            b.w('<div class="md">', esc(item.recommendation), "</div>")
        if item.controls:
            label = self.doc.content.controls_label
            b.w('<div class="refs">', esc(f"{label}: " if label else ""), esc(", ".join(item.controls)), "</div>")
        b.w("</div></div>")


def _package_kind(package_id: str) -> Optional[str]:
    """The kind of implementation of a work package, from its id: gpo:… (a Group Policy object), override:… (a local value overrides a Group Policy
    object), area:… (no implementation known) or the kind itself."""
    prefix = package_id.split(":", 1)[0]
    if prefix == "gpo":
        return "GroupPolicy"
    if prefix == "override":
        return "LocalSetting"
    if prefix == "area":
        return None
    return prefix if prefix in _CSS else "Unknown"
