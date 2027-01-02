# SPDX-License-Identifier: AGPL-3.0-only
"""Render a real, paginated SLA PDF without interpreting operator text as markup."""

from __future__ import annotations

import unicodedata
from html import escape
from itertools import groupby
from pathlib import Path
from threading import Lock
from typing import Any, cast

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer

_FONT_LOCK = Lock()
_CHINESE, _KOREAN = "STSong-Light", "HYGothic-Medium"
# The font of the image (backend/Dockerfile) with the letters that a PDF's Helvetica has
# not: Polish, Czech, Hungarian, Turkish, Greek, Russian and more. It goes into the file.
_WIDE = {
    "Helvetica": Path("/usr/share/fonts/dejavu/DejaVuSans.ttf"),
    "Helvetica-Bold": Path("/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
}


def _register_fonts() -> dict[str, TTFont]:
    """The fonts of a report, and for each Helvetica the wide one.

    PDF's standard CJK font support preserves Chinese and Korean names. Rendering
    those glyphs depends on the viewer's CJK font support; this is not PDF/A."""
    with _FONT_LOCK:
        known = pdfmetrics.getRegisteredFontNames()
        for name in (_CHINESE, _KOREAN):
            if name not in known:
                pdfmetrics.registerFont(UnicodeCIDFont(name))
        wide = {}
        for font, path in _WIDE.items():
            if path.is_file():  # not on a developer's machine without the image
                if path.stem not in known:
                    pdfmetrics.registerFont(TTFont(path.stem, str(path)))
                wide[font] = cast(TTFont, pdfmetrics.getFont(path.stem))
        return wide


def _shown(char: str, font: str, wide: TTFont | None) -> tuple[str, str]:
    """The font that has this character, and what is written: a question mark for one that
    none has. A PDF made a black box of it, or left it out."""
    if char == "\n" or char.encode("cp1252", "ignore"):
        return font, char
    if unicodedata.name(char, "").startswith("HANGUL"):
        return _KOREAN, char
    if "\u2e80" <= char <= "\ud7ff" or "\uf900" <= char <= "\ufaff" or "\uff00" <= char <= "\uffef":
        return _CHINESE, char
    # Hebrew and Arabic would come out from left to right.
    if wide is not None and unicodedata.bidirectional(char) not in ("R", "AL"):
        if ord(char) in wide.face.charToGlyph:
            return wide.fontName, char
    return font, "?"


def _marked_up(raw: str, font: str, wide: TTFont | None) -> tuple[str, bool]:
    """The text for a paragraph, each part in a font that has its letters; and whether its
    lines break as in Chinese, between any two characters."""
    shown = [_shown(char, font, wide) for char in unicodedata.normalize("NFC", raw)]
    used = {name for name, _ in shown}
    if wide is not None and wide.fontName in used:
        # One name in two fonts looks broken, and the wide one has the plain letters too.
        shown = [(wide.fontName if name == font else name, text) for name, text in shown]
    text = ""
    for name, group in groupby(shown, key=lambda pair: pair[0]):
        part = escape("".join(text for _, text in group)).replace("\n", "<br/>")
        text += part if name == font else f'<font name="{name}">{part}</font>'
    return text, bool(used & {_CHINESE, _KOREAN})


def write_sla_pdf(filepath: Path, data: dict[str, Any], title: str) -> None:
    wide = _register_fonts()

    styles = {
        "title": ParagraphStyle(
            "title",
            fontName="Helvetica-Bold",
            fontSize=21,
            leading=27,
            spaceAfter=16,
            textColor=colors.HexColor("#15334A"),
        ),
        "heading": ParagraphStyle(
            "heading",
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=17,
            spaceBefore=14,
            spaceAfter=6,
            keepWithNext=True,
        ),
        "body": ParagraphStyle("body", fontName="Helvetica", fontSize=10, leading=15, spaceAfter=5),
    }

    def paragraph(value: object, style: str = "body") -> Paragraph:
        selected = styles[style]
        text, chinese = _marked_up(str(value), selected.fontName, wide.get(selected.fontName))
        if chinese:
            selected = ParagraphStyle(style + "-cjk", parent=selected, wordWrap="CJK")
        return Paragraph(text, selected)

    def percent(value: object) -> str:
        return "Not measured" if value is None else f"{value}%"

    story: list[Flowable] = [
        paragraph("FreeSDN | SLA compliance", "title"),
        paragraph(title, "heading"),
        paragraph(f"Period: {data['period_start']} to {data['period_end']} (end exclusive)"),
        paragraph("Historical compliance", "heading"),
    ]
    compliance = data.get("compliance", {})
    for label, key in [
        ("Average", "avg_compliance_percent"),
        ("Minimum", "min_compliance_percent"),
        ("Maximum", "max_compliance_percent"),
    ]:
        story.append(paragraph(f"{label}: {percent(compliance.get(key))}"))
    story.append(paragraph(f"Snapshots: {compliance.get('snapshot_count', 0)}"))
    story.append(paragraph("Policies in this report", "heading"))
    policies = data.get("policies", [])
    if not policies:
        story.append(paragraph("No policies matched this report's scope."))
    for policy in policies:
        story.extend(
            [
                paragraph(policy.get("name", "Unnamed policy"), "heading"),
                paragraph(
                    f"Scope: {policy.get('scope', 'Unknown')} | Current status: {policy.get('status', 'Unknown')}"
                ),
                paragraph(
                    f"Current compliance (not the historical average): {percent(policy.get('current_compliance_percent'))}"
                ),
            ]
        )
    breaches = data.get("breaches", {})
    story.append(paragraph("Breaches overlapping the period", "heading"))
    story.append(paragraph(f"Total: {breaches.get('total', 0)}"))
    for category in ["by_severity", "by_status"]:
        for label, count in sorted(breaches.get(category, {}).items()):
            story.append(paragraph(f"{label}: {count}"))
    story.extend(
        [
            Spacer(1, 12),
            paragraph(
                "This report summarizes stored observations. No measurements means unavailable, not 100% compliance."
            ),
        ]
    )

    def footer(canvas: Canvas, document: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#536675"))
        canvas.drawString(42, 25, "FreeSDN SLA report")
        canvas.drawRightString(A4[0] - 42, 25, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(filepath),
        pagesize=A4,
        rightMargin=42,
        leftMargin=42,
        topMargin=40,
        bottomMargin=42,
        title=title,
        author="FreeSDN",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)
