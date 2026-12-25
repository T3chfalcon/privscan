"""Consent-banner dark patterns: click-depth and visual asymmetry between Accept and Reject."""

from __future__ import annotations

import re
from typing import Any

from ..models import Confidence, ConsentAction, EvidenceChain, EvidenceItem, Finding, Phase, Severity
from .base import Detector, DetectorContext

RGB_RE = re.compile(r"rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)")


def parse_rgb(value: str | None) -> tuple[float, float, float] | None:
    m = RGB_RE.match(value or "")
    if not m:
        return None
    return float(m.group(1)), float(m.group(2)), float(m.group(3))


def luminance(rgb: tuple[float, float, float]) -> float:
    def ch(c: float) -> float:
        c /= 255.0
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = rgb
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def contrast(a: str | None, b: str | None) -> float | None:
    ra, rb = parse_rgb(a), parse_rgb(b)
    if ra is None or rb is None:
        return None
    la, lb = sorted((luminance(ra), luminance(rb)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def prominence(style: dict[str, Any]) -> dict[str, float]:
    return {
        "area": float(style.get("area") or 0),
        "font_size": float(style.get("font_size") or 0),
        "text_contrast": contrast(style.get("color"), style.get("background")) or 1.0,
        "fill_saliency": contrast(style.get("background"), style.get("parent_background")) or 1.0,
    }


def asymmetry(accept: dict[str, Any], reject: dict[str, Any]) -> tuple[int, list[str]]:
    a, r = prominence(accept), prominence(reject)
    reasons: list[str] = []
    if r["area"] > 0 and a["area"] >= 2.0 * r["area"]:
        reasons.append(f"Accept is {a['area'] / r['area']:.1f}x larger than Reject")
    if a["fill_saliency"] >= 1.5 * r["fill_saliency"] and r["fill_saliency"] < 1.5:
        reasons.append(f"Accept is a filled, high-salience button (fill contrast {a['fill_saliency']:.1f}:1) while Reject blends "
                       f"into the banner ({r['fill_saliency']:.1f}:1)")
    if r["text_contrast"] < 3.0 <= a["text_contrast"]:
        reasons.append(f"Reject text contrast {r['text_contrast']:.1f}:1 fails WCAG (Accept: {a['text_contrast']:.1f}:1)")
    if a["font_size"] > 0 and r["font_size"] < 0.85 * a["font_size"]:
        reasons.append(f"Reject font {r['font_size']:.0f}px vs Accept {a['font_size']:.0f}px")
    return len(reasons), reasons


class DarkPatternScorer(Detector):
    name = "dark_pattern"
    description = "Asymmetric consent choices (buried or visually suppressed opt-out)."

    def run(self, ctx: DetectorContext) -> list[Finding]:
        pc = ctx.phase(Phase.REJECT)
        if pc is None or pc.consent is None:
            return []
        action: ConsentAction = pc.consent
        if action.accept_depth is None and action.outcome in ("not_found", "not_attempted"):
            return []  # no consent UI at all
        findings: list[Finding] = []
        base_item = EvidenceItem(
            kind="consent",
            summary=(f"Reject path: {' -> '.join([*action.click_path, action.button_text or '?'])} "
                     f"({action.depth or 'unreachable'} click(s)); Accept offered on first layer: {action.accept_depth == 1}"),
            url=action.page_url,
            data={"reject_depth": action.depth, "accept_depth": action.accept_depth, "click_path": action.click_path,
                  "accept_style": action.accept_style, "reject_style": action.reject_style},
        )
        accept_depth = action.accept_depth or 1
        if action.outcome in ("rejected",) and action.depth and action.depth > accept_depth:
            findings.append(Finding(
                detector=self.name,
                title=f"Opt-out buried: Reject requires {action.depth} clicks, Accept requires {accept_depth}",
                description=(f"'Accept' is available on the first banner layer, but rejecting requires navigating "
                             f"{' -> '.join(action.click_path)} before '{action.button_text}' appears. Regulators (EDPB "
                             "03/2022, CNIL) require refusing to be as easy as accepting."),
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                phase=Phase.REJECT,
                page_url=action.page_url or ctx.capture.target_url,
                target=action.cmp or "consent banner",
                tags=["dark-pattern", "consent", "click-depth"],
                evidence=EvidenceChain(items=[base_item]),
                remediation="Place a 'Reject all' button on the first layer, next to 'Accept all'.",
                dedupe_key="depth",
            ))
        elif action.outcome in ("not_found", "dismissed") and action.accept_depth == 1:
            findings.append(Finding(
                detector=self.name,
                title="No 'Reject all' option reachable in the consent banner",
                description=(f"'Accept' is offered on the first layer but no reject/decline control was found within "
                             f"{len(action.click_path) + 1} layer(s) (explored: {' -> '.join(action.click_path) or 'first layer only'})."),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                phase=Phase.REJECT,
                page_url=action.page_url or ctx.capture.target_url,
                target=action.cmp or "consent banner",
                tags=["dark-pattern", "consent"],
                evidence=EvidenceChain(items=[base_item]),
                remediation="Offer a 'Reject all' control on the first layer.",
                dedupe_key="no-reject",
            ))
        if action.accept_style and action.reject_style:
            n, reasons = asymmetry(action.accept_style, action.reject_style)
            if n >= 2:
                findings.append(Finding(
                    detector=self.name,
                    title="Visual asymmetry between Accept and Reject controls",
                    description="The opt-out control is visually suppressed: " + "; ".join(reasons) + ".",
                    severity=Severity.MEDIUM if n >= 3 else Severity.LOW,
                    confidence=Confidence.HIGH,
                    phase=Phase.REJECT,
                    page_url=action.page_url or ctx.capture.target_url,
                    target=action.cmp or "consent banner",
                    tags=["dark-pattern", "consent", "visual"],
                    evidence=EvidenceChain(items=[base_item]),
                    remediation="Render Accept and Reject with equal size, colour treatment and contrast.",
                    dedupe_key="visual",
                ))
        return findings
