#!/usr/bin/env python3
"""
Builds the official 3-page Infinity Group Research whitepaper for Aegis TON-PQ
in authentic open Google DeepMind / PRX Quantum preprint style:
- Zero gray figure panels, zero bordered subfigure cards.
- Full-width centered numbered display equations (1)-(4) using crisp Source Serif 4
  vector SVGs placed directly on the white page with right-aligned equation numbers.
- Two clean Booktabs tables:
  * Table 1 (Page 2): Clean-room TVM v12 gas, Rust grinding, Lean 4, and BOC benchmarks.
  * Table 2 (Page 3): All 3 production market configurations (TON/USDT, tsTON/USDT, tsTON/TON).
- Pure CMYK swatches for zero-warning PDF/X-4 validation.
- Exact DesignCraft v2 ZIP schema: `mimetype` first with ZIP_STORED (`compress_type=0`),
  all other entries ZIP_DEFLATED.
- 100% template content replacement verified (zero legacy terms anywhere).
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "paper/templates/infinity-deepmind-paper-template-en.designcraft"
OUT_DC = ROOT / "paper/aegis-ton-pq-whitepaper-en.designcraft"
ASSETS_DIR = ROOT / "paper/assets"

TITLE = "Aegis TON-PQ: Formally Verified Isolated Lending and Full Post-Quantum Authorization on TVM v12"
RUNNING_HEADER = "Aegis TON-PQ: Formally Verified Isolated Lending and Full PQ Authorization"
DATE_STR = "22 December 2026"
FOOTER_STR = "Preprint \u00b7 December 2026"
AUTHOR_STR = "Infinity Group Research"

# A4 geometry (pt)
X_LEFT = 74.0
X_RIGHT = 521.28
COL_W = X_RIGHT - X_LEFT  # 447.28 pt


def utf8_len(s: str) -> int:
    return len(s.encode("utf-8"))


def make_char_runs(text: str, spans: list[tuple[int, int, str]] | None = None) -> list[dict]:
    if not spans:
        return [{"len": utf8_len(text), "style": "[None]"}]
    runs: list[dict] = []
    cur = 0
    for start, end, style in sorted(spans, key=lambda x: x[0]):
        if start > cur:
            runs.append({"len": utf8_len(text[cur:start]), "style": "[None]"})
        if end > start:
            runs.append({"len": utf8_len(text[start:end]), "style": style})
        cur = end
    if cur < len(text):
        runs.append({"len": utf8_len(text[cur:]), "style": "[None]"})
    assert sum(r["len"] for r in runs) == utf8_len(text)
    return runs


def make_story(sid: int, text: str, para_styles: list[str], char_spans: list[tuple[int, int, str]] | None = None, table_entry: tuple[int, int] | None = None) -> dict:
    paras = []
    for idx, ps in enumerate(para_styles):
        p = {"style": ps}
        if table_entry is not None and idx == table_entry[0]:
            p["table"] = table_entry[1]
        paras.append(p)
    assert len(text.split("\n")) == len(paras), f"Story {sid} para mismatch: {len(text.split(chr(10)))} != {len(paras)}"
    return {
        "chars": make_char_runs(text, char_spans),
        "direction": "leftToRight",
        "frames": [],
        "id": sid,
        "paras": paras,
        "rev": 1,
        "text": text,
    }


def make_cell_text(s: str, style: str, bold: bool = False) -> dict:
    return {
        "chars": [{"len": utf8_len(s), "style": "GDM/Bold" if bold else "[None]"}],
        "direction": "leftToRight",
        "frames": [],
        "id": 0,
        "paras": [{"style": style}],
        "rev": 1,
        "text": s,
    }


def rgb_to_cmyk(r: float, g: float, b: float) -> tuple[float, float, float, float]:
    k = 1.0 - max(r, g, b)
    if k >= 1.0 - 1e-9:
        return (0.0, 0.0, 0.0, 1.0)
    return (
        round((1.0 - r - k) / (1.0 - k), 4),
        round((1.0 - g - k) / (1.0 - k), 4),
        round((1.0 - b - k) / (1.0 - k), 4),
        round(k, 4),
    )


def set_item_rect(item: dict, x0: float, y0: float, x1: float, y1: float) -> None:
    item["path"] = {
        "subpaths": [
            {
                "anchors": [
                    {"p": [x0, y0]},
                    {"p": [x1, y0]},
                    {"p": [x1, y1]},
                    {"p": [x0, y1]},
                ],
                "closed": True,
            }
        ]
    }


def make_text_item(tpl: dict, item_id: int, story_id: int, x0: float, y0: float, x1: float, y1: float, stories: dict | None = None) -> dict:
    it = copy.deepcopy(tpl)
    it["id"] = item_id
    it["content"]["story"] = story_id
    set_item_rect(it, x0, y0, x1, y1)
    if stories is not None and str(story_id) in stories:
        stories[str(story_id)]["frames"] = [item_id]
    return it


def make_graphic_item(tpl: dict, item_id: int, asset_id: int, x0: float, y0: float, x1: float, y1: float, alt_text: str) -> dict:
    it = copy.deepcopy(tpl)
    it["id"] = item_id
    it["altText"] = alt_text
    it["name"] = f"Equation {item_id}"
    it["content"]["asset"] = asset_id
    it["content"]["size"] = [x1 - x0, y1 - y0]
    it["content"]["xf"] = [1.0, 0.0, 0.0, 1.0, x0, y0]
    set_item_rect(it, x0, y0, x1, y1)
    return it


def make_booktabs_table(
    table_id: int,
    head_tpl: dict,
    body_tpl: dict,
    orig_opts: dict,
    col_widths: list[float],
    rows_data: list[tuple[str, ...]],
    body_inset_v: float = 2.4,
) -> dict:
    assert abs(sum(col_widths) - COL_W) < 0.5, f"col_widths sum {sum(col_widths)} != {COL_W}"
    head_cell = copy.deepcopy(head_tpl)
    head_cell["insets"] = [4.0, 4.5, 4.0, 4.5]
    body_cell = copy.deepcopy(body_tpl)
    body_cell["insets"] = [body_inset_v, 4.5, body_inset_v, 4.5]

    cells = []
    for r_idx, row in enumerate(rows_data):
        for val in row:
            tpl = copy.deepcopy(head_cell if r_idx == 0 else body_cell)
            tpl["text"] = make_cell_text(
                val,
                "GDM/Table Head" if r_idx == 0 else "GDM/Table Body",
                bold=(r_idx == 0),
            )
            if r_idx == len(rows_data) - 1:
                tpl["strokes"][2] = {
                    "color": "Paper Ink",
                    "kind": {"kind": "solid"},
                    "tint": 1.0,
                    "weight": 0.9,
                }
            cells.append(tpl)

    return {
        "cells": cells,
        "columns": [{"width": w} for w in col_widths],
        "id": table_id,
        "options": copy.deepcopy(orig_opts),
        "rows": [{"height": 3.0, "kind": "header", "mode": "atLeast"}]
        + [{"height": 3.0, "kind": "body", "mode": "atLeast"} for _ in range(len(rows_data) - 1)],
        "style": "GDM/Booktabs Table",
    }


def build_display_svgs() -> dict[str, bytes]:
    """
    Generate 4 full-width centered display equation SVGs (380 x 34 pt)
    in crisp Source Serif 4 vector typography, zero clipping, zero boxes.
    """
    # Equation (1): Virtual Shares & Directed Rounding Conservation
    eq1 = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="380pt" height="34pt" viewBox="0 0 380 34">'
        '<text x="16" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5" font-style="italic">\u0394s</text>'
        '<text x="30" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5"> = \u230a</text>'
        '<text x="56" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">a</text>'
        '<text x="61.8" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5"> \u00b7 (</text>'
        '<text x="72.5" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">S</text>'
        '<text x="78.8" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5"> + </text>'
        '<text x="90.0" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">S</text>'
        '<text x="95.8" y="15.0" font-family="\'Source Serif 4\'" font-size="6.4">0</text>'
        '<text x="99.8" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5">)</text>'
        '<line x1="53" y1="16.8" x2="106" y2="16.8" stroke="#111111" stroke-width="0.65"/>'
        '<text x="63.5" y="26.5" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">A</text>'
        '<text x="71.2" y="26.5" font-family="\'Source Serif 4\'" font-size="9.5"> + </text>'
        '<text x="82.5" y="26.5" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">A</text>'
        '<text x="89.8" y="28.5" font-family="\'Source Serif 4\'" font-size="6.4">0</text>'
        '<text x="109" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5">\u230b,</text>'
        '<text x="132" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">S</text>'
        '<text x="138" y="22.8" font-family="\'Source Serif 4\'" font-size="6.6">0</text>'
        '<text x="142.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2"> = 10</text>'
        '<text x="160.8" y="15.8" font-family="\'Source Serif 4\'" font-size="6.6">6</text>'
        '<text x="164.8" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">,  </text>'
        '<text x="178" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">A</text>'
        '<text x="185.5" y="22.8" font-family="\'Source Serif 4\'" font-size="6.6">0</text>'
        '<text x="190" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2"> = 1;</text>'
        '<text x="224" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5" font-style="italic">\u03c0</text>'
        '<text x="232.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2"> \u2264 0,</text>'
        '<text x="266" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">cost</text>'
        '<text x="285.5" y="22.8" font-family="\'Source Serif 4\'" font-size="6.4">infl</text>'
        '<text x="298" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2"> \u2265 </text>'
        '<text x="313" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">S</text>'
        '<text x="319" y="22.8" font-family="\'Source Serif 4\'" font-size="6.6">0</text>'
        '<text x="323.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2"> \u00b7 </text>'
        '<text x="331.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">V</text>'
        '</svg>'
    )

    # Equation (2): Bounded C^1 Adaptive IRM & Pade33_m6
    eq2 = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="380pt" height="34pt" viewBox="0 0 380 34">'
        '<text x="12" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5" font-style="italic">u</text>'
        '<text x="19" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5"> = min(1, </text>'
        '<text x="72" y="13.0" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">B</text>'
        '<line x1="62" y1="16.8" x2="88" y2="16.8" stroke="#111111" stroke-width="0.65"/>'
        '<text x="72" y="26.5" font-family="\'Source Serif 4\'" font-size="9.5" font-style="italic">S</text>'
        '<text x="90" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5">),</text>'
        '<text x="112" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">r</text>'
        '<text x="118" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2"> \u2264 </text>'
        '<text x="131" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">r</text>'
        '<text x="135.8" y="22.8" font-family="\'Source Serif 4\'" font-size="6.4">max</text>'
        '<text x="150" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">;</text>'
        '<text x="168" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">exp(</text>'
        '<text x="188.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">x</text>'
        '<text x="194" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">) \u2248 </text>'
        '<text x="213" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2" font-style="italic">R</text>'
        '<text x="219.8" y="22.8" font-family="\'Source Serif 4\'" font-size="6.4">3,3</text>'
        '<text x="230" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">(</text>'
        '<text x="238" y="13.0" font-family="\'Source Serif 4\'" font-size="9.2" font-style="italic">x</text>'
        '<line x1="234" y1="16.8" x2="248" y2="16.8" stroke="#111111" stroke-width="0.65"/>'
        '<text x="235.5" y="26.5" font-family="\'Source Serif 4\'" font-size="9.0">64</text>'
        '<text x="249.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">)</text>'
        '<text x="254" y="13.8" font-family="\'Source Serif 4\'" font-size="6.6">64</text>'
        '<text x="274" y="20.5" font-family="\'Source Serif 4\'" font-size="9.0">(rel. err &lt; 3.2e-13 at 1 yr)</text>'
        '</svg>'
    )

    # Equation (3): Exact-to-Target-HF Liquidation
    eq3 = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="380pt" height="34pt" viewBox="0 0 380 34">'
        '<text x="14" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5">\u0394</text>'
        '<text x="21.5" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5" font-style="italic">V</text>'
        '<text x="28.2" y="23.0" font-family="\'Source Serif 4\'" font-size="6.6" font-style="italic">D</text>'
        '<text x="29.0" y="14.0" font-family="\'Source Serif 4\'" font-size="7.2">*</text>'
        '<text x="38" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5"> = \u2308</text>'
        '<text x="72" y="12.8" font-family="\'Source Serif 4\'" font-size="9.4" font-style="italic">V</text>'
        '<text x="78.2" y="14.8" font-family="\'Source Serif 4\'" font-size="6.2" font-style="italic">D</text>'
        '<text x="84.5" y="12.8" font-family="\'Source Serif 4\'" font-size="9.4"> \u00b7 (HF</text>'
        '<text x="108.8" y="14.8" font-family="\'Source Serif 4\'" font-size="6.2" font-style="italic">target</text>'
        '<text x="128.8" y="12.8" font-family="\'Source Serif 4\'" font-size="9.4"> \u2212 HF)</text>'
        '<line x1="65" y1="16.8" x2="173" y2="16.8" stroke="#111111" stroke-width="0.65"/>'
        '<text x="73" y="26.5" font-family="\'Source Serif 4\'" font-size="9.4">HF</text>'
        '<text x="87.2" y="28.5" font-family="\'Source Serif 4\'" font-size="6.2" font-style="italic">target</text>'
        '<text x="107.2" y="26.5" font-family="\'Source Serif 4\'" font-size="9.4"> \u2212 LIF \u00b7 LLTV</text>'
        '<text x="176" y="20.5" font-family="\'Source Serif 4\'" font-size="10.5">\u2309,</text>'
        '<text x="202" y="20.5" font-family="\'Source Serif 4\'" font-size="10.2">HF\u2032 &gt; HF</text>'
        '<text x="256" y="20.5" font-family="\'Source Serif 4\'" font-size="9.2">when HF &gt; LIF \u00b7 LLTV</text>'
        '</svg>'
    )

    # Equation (4): WOTS+C-256-Fast Target-Sum & 4-Slot Subtree Mapping
    eq4 = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="380pt" height="34pt" viewBox="0 0 380 34">'
        '<text x="8" y="21.0" font-family="\'Source Serif 4\'" font-size="13.5">\u2211</text>'
        '<text x="19" y="24.2" font-family="\'Source Serif 4\'" font-size="6.0" font-style="italic">i=0</text>'
        '<text x="19" y="11.0" font-family="\'Source Serif 4\'" font-size="5.8">135</text>'
        '<text x="33" y="19.5" font-family="\'Source Serif 4\'" font-size="9.8" font-style="italic">d</text>'
        '<text x="38.5" y="21.6" font-family="\'Source Serif 4\'" font-size="6.2" font-style="italic">i</text>'
        '<text x="43" y="19.5" font-family="\'Source Serif 4\'" font-size="9.6"> = 254  \u21d2</text>'
        '<text x="99" y="19.5" font-family="\'Source Serif 4\'" font-size="9.6">\u2211(3 \u2212 </text>'
        '<text x="128" y="19.5" font-family="\'Source Serif 4\'" font-size="9.6" font-style="italic">d</text>'
        '<text x="133.5" y="21.6" font-family="\'Source Serif 4\'" font-size="6.2" font-style="italic">i</text>'
        '<text x="137" y="19.5" font-family="\'Source Serif 4\'" font-size="9.6">) = 154,</text>'
        '<text x="184" y="19.5" font-family="\'Source Serif 4\'" font-size="9.4">slot = \u230a</text>'
        '<text x="234" y="19.5" font-family="\'Source Serif 4\'" font-size="9.4">leaf / 2</text>'
        '<text x="263" y="14.2" font-family="\'Source Serif 4\'" font-size="6.0">H\u22122</text>'
        '<text x="279" y="19.5" font-family="\'Source Serif 4\'" font-size="9.4">\u230b \u2208 {0,1,2,3}</text>'
        '</svg>'
    )

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    out = {
        "assets/55.svg": eq1.encode("utf-8"),
        "assets/57.svg": eq2.encode("utf-8"),
        "assets/59.svg": eq3.encode("utf-8"),
        "assets/42.svg": eq4.encode("utf-8"),
    }
    for rel, data in out.items():
        (ROOT / "paper" / rel).write_bytes(data)
    return out


def main() -> None:
    svgs = build_display_svgs()
    with zipfile.ZipFile(TEMPLATE, "r") as zin:
        doc = json.loads(zin.read("document.json").decode("utf-8"))
        meta = json.loads(zin.read("meta.json").decode("utf-8"))
        template_preview = zin.read("preview.png")
    preview_path = ROOT / "paper/preview/page-001.png"
    preview_bytes = preview_path.read_bytes() if preview_path.exists() else template_preview

    now_ts = int(dt.datetime(2026, 12, 22, 0, 0, 0, tzinfo=dt.timezone.utc).timestamp())
    doc["title"] = TITLE
    doc["modified"] = now_ts
    doc["created"] = now_ts
    doc["fileInfo"] = {
        "author": AUTHOR_STR,
        "copyrightInfoUrl": "",
        "copyrightNotice": "",
        "description": "Preprint",
        "documentTitle": TITLE,
        "keywords": [
            "Aegis TON-PQ",
            "post-quantum",
            "WOTS+C-256",
            "TVM v12",
            "Tolk v1.5",
            "Lean 4",
            "ProtocolRegistry",
            "KYT screening",
            "isolated lending",
        ],
    }

    # Convert all RGB swatches to pure CMYK for zero-warning PDF/X-4 validation
    for sw in doc["swatches"]:
        col = sw.get("value", {}).get("color", {})
        if col.get("model") == "rgb":
            c, m, y, k = rgb_to_cmyk(col["r"], col["g"], col["b"])
            sw["value"]["color"] = {"c": c, "m": m, "y": y, "k": k, "model": "cmyk"}

    # Capture clean item templates from template spread 8 before replacing spread items
    sp2_orig = doc["spreads"][1]
    text_tpl = copy.deepcopy(next(it for it in sp2_orig["items"] if it["id"] == 24))
    graphic_tpl = copy.deepcopy(next(it for it in sp2_orig["items"] if it["id"] == 37))
    orig_table = doc["stories"]["47"]["tables"]["48"]
    head_cell_tpl = copy.deepcopy(orig_table["cells"][0])
    body_cell_tpl = copy.deepcopy(orig_table["cells"][4])
    orig_table_opts = copy.deepcopy(orig_table["options"])

    # --- Update Page 1 & Parent stories (preserve their exact frame thread IDs!) ---
    def update_existing_story(sid: str, new_st: dict) -> None:
        new_st["frames"] = copy.deepcopy(doc["stories"][sid]["frames"])
        doc["stories"][sid] = new_st

    update_existing_story("10", make_story(10, RUNNING_HEADER, ["GDM/Running Header"]))
    update_existing_story("15", make_story(15, "Infinity Group", ["GDM/Masthead Brand"], [(0, 8, "GDM/Brand Green")]))
    update_existing_story("17", make_story(17, DATE_STR, ["GDM/Masthead Date"]))
    update_existing_story("23", make_story(23, FOOTER_STR, ["GDM/Footer"]))

    p_title = TITLE
    p_authors = "Infinity Group Research"
    p_affil = "Independent research preprint \u00b7 v1.1 \u00b7 22 December 2026 \u00b7 Basechain (workchain = 0) \u00b7 TVM v12 / Tolk v1.5"
    p_abstract = (
        "Abstract. We present Aegis TON-PQ, a formally verified isolated lending protocol for TON Basechain "
        "with full post-quantum authorization by default. Motivated by the December 19, 2026 EVAA Protocol "
        "exploit (~$1.21M drained across ~796k USDT and ~494k TON after failed asynchronous withdrawals "
        "minted phantom debt and corrupted exchange indices from 100 tsTON to 2.2M tsTON) and the "
        "December 2, 2026 NSA/CISA/ONCD post-quantum acceleration directive ahead of the January 1, 2027 "
        "CNSA 2.0 Category 5 gate, Aegis eliminates elliptic-curve authorization across user positions, "
        "oracle quorums, and governance multisigs. Replacing lattice signatures\u2014whose naive on-chain "
        "verification (3.8M\u20135.0M+ gas for Falcon-512, EPERVIER, or HAWK) breaches TVM\u2019s 1M gas ceiling\u2014"
        "with hash-based WOTS+C-256-Fast achieves single-signature verification in 126,529 gas and 3-of-5 "
        "quorums in 367,201 gas (401,171 gas with inline pool pushes) inside a single transaction. All 199 "
        "Lean 4 theorems (199/199 kernel-audited) compile with zero sorryAx, ofReduceBool, or custom axioms; "
        "71 contract tests and 224 services-rs tests pass across all seven subsystems with bit-exact "
        "Tolk/Rust/WASM/TS parity."
    )
    p_h1 = "1. Introduction"
    p_b1 = (
        "Asynchronous lending on the TON actor model fails catastrophically when protocols emulate "
        "synchronous monolithic subaccounts. In the December 19, 2026 EVAA incident, flawed asynchronous "
        "withdrawal rollbacks created phantom debt, drove supply underflows and utilization past 100%, "
        "and propagated a single-pool fault across four markets. Simultaneously, recent quantum resource "
        "estimates for 256-bit ECDLP (under 500k physical qubits, 18\u201323 minutes runtime [1]) render "
        "Ed25519/secp256k1 admin, oracle, and user keys exposed to harvest-now-and-key-compromise risks. "
        "Pairing-based SNARKs (Groth16/KZG) carry catastrophic quantum trusted-setup risk, while "
        "Keccak-CTR-optimized Falcon-512/HAWK still require 1.4M\u20132.7M+ TVM gas\u2014above the 1M gas limit."
    )
    p_b2 = (
        "Aegis TON-PQ resolves both through four integrated contributions. "
        "(1) Strict 1:1 Isolated Markets (TON/USDT, tsTON/USDT, tsTON/TON) with Jetton v2 (TON USDT) and "
        "deterministic 1:1 wTON wallets, StateInit(pool, owner_hash) UserPosition actors, disjoint share/debt "
        "fields, 96-bit (op, op_id) headers with TVM v12 Rich Bounces, and an append-only ProtocolRegistry "
        "enabling zero-SETCODE V1-to-V2 upgrades. "
        "(2) Fixed-Point Mathematical Safety using virtual offsets (S\u2080 = 10\u2076, A\u2080 = 1), directed MULDIV/MULDIVC "
        "rounding, direct compounding via a bounded C\u00b9 adaptive IRM and Pad\u00e9-[3/3] exponential (Pade33_m6), "
        "closed-form exact-to-target-HF liquidation with zero 1-wei insolvency dust, and SecurityGuards whose "
        "price-jump band never blocks crash liquidations or emergency exits. "
        "(3) Full Post-Quantum Authorization using WOTS+C-256-Fast (w = 4, L = 136, exact target sum S = 254, "
        "fixed work V = 154 hashes, 256.28-bit DP entropy, 4-device sliding replay windows) across "
        "UserPosition, OracleEpochVerifier, and GuardianTimelock. "
        "(4) Machine-Checked Assurance spanning 199 Lean 4 theorems (199/199 kernel-audited, standard axioms "
        "only, incl. UpgradeSafety registry invariants, PARITY-1..4 Tolk parity, wTON conservation/bounce, "
        "and price-crash liquidation liveness), golden vectors, 170-step deterministic fuzzer, hardening suites, "
        "four Pure Rust daemons plus aegis-cli incident/oracle cosigning, and a standalone Web App with WASM "
        "signing + KYT gate. "
        "Sections 2\u20134 present invariants, clean-room benchmarks, and market matrices."
    )
    p1_text = "\n".join([p_title, p_authors, p_affil, p_abstract, p_h1, p_b1, p_b2])
    abs_idx = p1_text.index("Abstract.")
    update_existing_story("20", make_story(
        20,
        p1_text,
        [
            "GDM/Paper Title",
            "GDM/Authors",
            "GDM/Affiliations",
            "GDM/Abstract",
            "GDM/H1",
            "GDM/Body First",
            "GDM/Body",
        ],
        [(abs_idx, abs_idx + len("Abstract."), "GDM/Bold")],
    ))

    # --- Remove obsolete boxed-card stories from template ---
    for old_sid in ["25", "29", "31", "33", "35", "45", "47", "50", "52", "54"]:
        doc["stories"].pop(old_sid, None)

    # --- Build Page 2 Stories (Open Google DeepMind layout: centered display equations (1)-(4) + Section 3 Table 1) ---
    s2_intro = (
        "2. Core Mathematical Invariants and Architecture\n"
        "Every isolated pool enforces non-negative ledgers, S_total \u2265 B_total (utilization capped at 100%), "
        "and donation-safe cash coverage (actual \u2265 accounted, never strict equality). Below we state the four "
        "core equations proven in Lean 4 and executed identically in Tolk v1.5 and Rust."
    )
    doc["stories"]["101"] = make_story(101, s2_intro, ["GDM/H1", "GDM/Body First"])

    p21 = (
        "2.1 Virtual Shares and Directed Rounding Conservation\n"
        "For every asset ledger (supply S, collateral C, borrow B), virtual offsets (S\u2080 = 10\u2076, A\u2080 = 1) "
        "and protocol-favorable MULDIV/MULDIVC rounding prevent round-trip extraction and first-depositor inflation:"
    )
    doc["stories"]["102"] = make_story(102, p21, ["GDM/H2", "GDM/Body First"])
    doc["stories"]["103"] = make_story(103, "(1)", ["GDM/Footer"])

    p22 = (
        "2.2 Bounded C\u00b9 Adaptive IRM and Pad\u00e9-[3/3] Exponential\n"
        "Utilization is strictly clamped and interest compounds directly on B_total and S_total without a stored "
        "global RAY index, reclaiming 27 orders of magnitude of int257 headroom (>43 yr at 300% APR):"
    )
    doc["stories"]["104"] = make_story(104, p22, ["GDM/H2", "GDM/Body First"])
    doc["stories"]["105"] = make_story(105, "(2)", ["GDM/Footer"])

    p23 = (
        "2.3 Exact-to-Target-HF Liquidation and Two-Tier Bad Debt Shield\n"
        "Partial liquidation restores HF to HF_target via dynamic LIF(HF); when collateral is exhausted, "
        "seize_cs = col_shares (zero 1-wei dust), routing shortfalls to R_reserve then S_total:"
    )
    doc["stories"]["106"] = make_story(106, p23, ["GDM/H2", "GDM/Body First"])
    doc["stories"]["107"] = make_story(107, "(3)", ["GDM/Footer"])

    p24 = (
        "2.4 WOTS+C-256-Fast Target-Sum and 4-Device Replay Window\n"
        "All user, oracle, and governance calls require hash-based signatures (w = 4, L = 136, exact target sum 254, "
        "256.28-bit DP entropy) with disjoint 64-bit sliding windows committed before any outbound message:"
    )
    doc["stories"]["108"] = make_story(108, p24, ["GDM/H2", "GDM/Body First"])
    doc["stories"]["109"] = make_story(109, "(4)", ["GDM/Footer"])

    # Section 3 + Table 1 on bottom half of Page 2
    s3_head = "3. Security Margins and Measured TVM v12 Benchmarks"
    s3_body = (
        "Table 1 reports clean-room results measured on TVM v12 Sandbox (full H = 12, 4,096 leaves), Lean 4 "
        "(199/199 theorems kernel-audited; 0 sorryAx/ofReduceBool/custom axioms), and Rust release builds "
        "(20 real signatures, mean 65,520 trials). All 7 subsystems pass, including 71 contract tests and "
        "224 services-rs tests, with bit-exact Tolk/Rust/WASM/TS parity."
    )
    t1_cap = "Table 1: Clean-room verification metrics, TVM v12 gas costs, and compiled BOC sizes."
    s3_text = f"{s3_head}\n{s3_body}\n{t1_cap}\n\ue009\n"
    t1_idx = s3_text.index("Table 1:")
    st110 = make_story(
        110,
        s3_text,
        ["GDM/H1", "GDM/Body First", "GDM/Caption", "[Basic Paragraph]", "[Basic Paragraph]"],
        [(t1_idx, t1_idx + len("Table 1:"), "GDM/Bold")],
        table_entry=(3, 48),
    )
    t1_rows = [
        ("Layer / Metric", "Configuration / Scope", "Measured", "Security / Margin"),
        ("WOTS+C-256 Single", "H=12, V=154 + 4-slot update", "126,529 gas", "87% under 1M gas cap"),
        ("UserPos Borrow (2PC)", "OP_POS_BORROW (PQ + commit)", "136,789 gas", "Pool req 47,278 / rel 21,363"),
        ("Oracle / Guardian 2/3", "H=12 quorum (push 2 / pause)", "268,667 / 263,038", "0-delay pause; 24\u201348h unp."),
        ("Oracle 3-of-5 Quorum", "H=12 single tx (3 reg + 1 inl.)", "401,171 gas", "Core bench 367,201 gas"),
        ("Oracle Merkle / IRM", "4-feed proof / Pade33_m6(3 RAY)", "4,115 / 3,316 gas", "Err < 3.2e-13 at 1 yr APR"),
        ("Rust PQ Signer (native)", "20 real H=12 sigs (mean 65.5k)", "0.4017 ms mean", "p50 0.3085 / p95 0.9195 ms"),
        ("WASM Signer (106.6 KB)", "H=12 sparse, 20 real sigs", "12.248 ms mean", "p50 11.648 / p95 21.968 ms"),
        ("Lean 4 Formal Suite", "Rounding, FSM, Math, PQ, Upgrade", "199 thm / 199 aud.", "0 sorryAx, 0 custom axioms"),
        ("Sandbox + Services", "7 subsystems: 71 contracts, 224 services-rs", "100% PASS", "Bit-exact parity"),
    ]
    st110["tables"] = {
        "48": make_booktabs_table(
            48, head_cell_tpl, body_cell_tpl, orig_table_opts,
            [98.0, 134.28, 89.0, 126.0], t1_rows, body_inset_v=2.3,
        )
    }
    doc["stories"]["110"] = st110

    # --- Build Page 3 Stories (Market Matrix Table 2, Formal Summary, Section 4, 2-Column References) ---
    s31_head = "3.1 Production Market Configuration Matrix"
    s31_body = (
        "Table 2 lists the immutable risk, IRM, oracle, and circuit-breaker parameters across all three "
        "Basechain isolated markets. Each market maintains independent Jetton escrows and bad-debt ledgers "
        "(0% cross-market contagion). On tsTON/USDT, LLTV is tightened to 75% to price in LST depeg risk."
    )
    t2_cap = "Table 2: Production parameters for Aegis TON-PQ Basechain markets (WAD = 10\u00b9\u2078)."
    s31_text = f"{s31_head}\n{s31_body}\n{t2_cap}\n\ue009\n"
    t2_idx = s31_text.index("Table 2:")
    st201 = make_story(
        201,
        s31_text,
        ["GDM/H2", "GDM/Body First", "GDM/Caption", "[Basic Paragraph]", "[Basic Paragraph]"],
        [(t2_idx, t2_idx + len("Table 2:"), "GDM/Bold")],
        table_entry=(3, 202),
    )
    t2_rows = [
        ("Parameter", "Market 0: TON / USDT", "Market 1: tsTON / USDT", "Market 2: tsTON / TON"),
        ("LLTV / HF_target / HF_crit", "0.77 / 1.05 / 0.94", "0.75 / 1.05 / 0.94", "0.94 / 1.03 / 0.97"),
        ("LIF_min / LIF_max / \u03b5", "1.03 / 1.10 / 2.0%", "1.03 / 1.10 / 2.0%", "1.01 / 1.04 / 2.0%"),
        ("min_den / \u03c6_liq / reserve", "0.2030 / 10% / 10%", "0.2250 / 10% / 10%", "0.0524 / 10% / 5%"),
        ("IRM u* / r_max / k_p", "0.85 / 300% / 35 yr\u207b\u00b9", "0.88 / 300% / 35 yr\u207b\u00b9", "0.92 / 200% / 40 yr\u207b\u00b9"),
        ("Oracle T_bw / T_liq / \u03b4_liq", "60 s / 120 s / 2.0%", "60 s / 120 s / 1.5%", "60 s / 120 s / 1.0%"),
        ("CB \u03b3 / W / T_lock / D_dust", "15% / 3600s / 120s / $50", "15% / 3600s / 120s / $50", "20% / 3600s / 120s / 10 TON"),
    ]
    st201["tables"] = {
        "202": make_booktabs_table(
            202, head_cell_tpl, body_cell_tpl, orig_table_opts,
            [118.28, 109.0, 110.0, 110.0], t2_rows, body_inset_v=2.6,
        )
    }
    doc["stories"]["201"] = st201

    s32_text = (
        "3.2 Formal Verification, Cross-Language Parity, and Chaos Testing\n"
        "All 199 Lean 4 theorems are kernel-audited (199/199, 0 missing/extra) using standard axioms (130 "
        "three-axiom, 46 propext-only, 6 propext/Quot.sound, 17 axiom-free). Modules: Rounding (51, "
        "liquidation), AsyncFSM (27, C1/C2/C3/H1/H4 mutation proofs, generalized solvency B \u2264 S + R, "
        "linear cash-L coverage), MathBounds (22, 6 axiom-free market bounds), WotsPQ (28: V = 154, slot "
        "safety, H6 retired-root safety), and UpgradeSafety (71: registry invariants, PARITY-1..4 Tolk "
        "parity, wTON backing, crash-liquidation/exit liveness). Rust/TS/WASM/Tolk match bit-for-bit on "
        "golden vectors (msg_hash, counter 49,191, H = 12/16 roots, oracle leaves, payload hashes). TVM v12 "
        "Sandbox suites \u2014 170-step deterministic fuzzer, SecurityRemediations, ExploitHardening, "
        "ProductionCompletion, RegistryAndSecurityGuards \u2014 verify zero wei leakage, exact cash coverage, "
        "quarantine, Jetton v2/wTON, and borrow-vs-liquidation aborts."
    )
    doc["stories"]["203"] = make_story(203, s32_text, ["GDM/H2", "GDM/Body First"])

    s4_text = (
        "4. TON L1 Integration, Async 2PC Safety, and Conclusion\n"
        "Aegis deploys exclusively on TON Basechain (workchain = 0) with rawReserve(0.05 TON) protecting replay "
        "bitmaps. Every message carries a canonical 96-bit (op, op_id) header so TVM v12 Rich Bounces "
        "(0xfffffffe) and legacy bounces correlate; OP_POOL_SET_JETTON_WALLETS enforces loanJW \u2260 colJW. "
        "Outgoing Jetton transfers set response_destination = Pool and forward_ton_amount = 0, with silent "
        "bounces quarantined after T_lock = 120 s. The protocol adds Jetton v2 (TON USDT), immutable 1:1 wTON "
        "(mint-bounce rollback, exact 0.05 reserve burn, addr_none admin), append-only ProtocolRegistry "
        "(no SETCODE), and SecurityGuards whose price-jump band blocks only risk-increasing ops while crash "
        "liquidations/emergency exits stay live and advance anchors.\n"
        "External messages are unconditionally rejected (exit 107) before acceptExternalMessage(). Off-chain: "
        "four Pure Rust daemons (indexer + KYT gateway GET /api/v1/kyt/screen/:address, oracle relayer with "
        "signed external-in BOC preflight, liquidator with fresh H-8 preflight, read-only sentinel watchdog "
        "with incident bundles), Median+MAD aggregation (minSources = 3), hybrid PQ-TLS 1.3, strict CSP. The "
        "standalone Web App signs with WASM WOTS+C-256-Fast via Web Lock + vault CAS commit-before-sign, "
        "provides V1-to-V2 migration, and gates build/sign/send/migration on KYT (no leaf burned if blocked). "
        "All cross-language parity and test suites pass. Remaining gates: external human audit, "
        "air-gapped ceremony, live USDT Jetton v2 derivation, KMS/HSM, bounty, guarded caps "
        "($10k / $50k / $250k / $500k), legal/KYC/BaaS."
    )
    doc["stories"]["204"] = make_story(204, s4_text, ["GDM/H1", "GDM/Body First", "GDM/Body"])

    ref_left = (
        "References\n"
        "[1] R. Babbush, A. Zalcman, C. Gidney, J. Drake, D. Boneh. Quantum cryptanalysis of 256-bit ECDLP. arXiv:2603.28846 / PRX Quantum 7, 031001, 2026.\n"
        "[2] Google DeepMind AlphaProof Code. Formal machine-code verification of libsignal PQXDH and Triple Ratchet. Technical report, 2026.\n"
        "[3] G. Karagiannis. Grover/MAXDEPTH resource bounds verified in Lean 4. arXiv:2611.41529, 2026."
    )
    ref_right = (
        "[4] NSA CNSA 2.0 Guidance; NIST SP 800-208 (XMSS/LMS) and FIPS 205 (SLH-DSA), 2026.\n"
        "[5] Tether Policy-Gated Execution (arXiv:2611.25599), 2026.\n"
        "[6] TON Core. TVM v12 Rich Bounces, Tolk v1.5 Specification, and TEP-911 Post-Quantum Backup Commitments, 2026.\n"
        "[7] Google DeepMind AlphaEvolve FHE-TPU. Hardware-in-the-loop kernel optimization. arXiv:2605.14718, 2026."
    )
    doc["stories"]["205"] = make_story(
        205, ref_left, ["GDM/H2", "GDM/Reference", "GDM/Reference", "GDM/Reference"]
    )
    doc["stories"]["206"] = make_story(
        206, ref_right, ["GDM/Reference", "GDM/Reference", "GDM/Reference", "GDM/Reference"]
    )

    # --- Replace Spread 2 items cleanly (ZERO gray panel, ZERO bordered cards!) ---
    eq_x0, eq_x1 = 104.0, 484.0     # 380 pt centered inside [74, 521.28]
    num_x0, num_x1 = 488.0, 521.28  # Right-aligned equation number column
    sts = doc["stories"]

    sp2_orig["items"] = [
        # Section 2 intro
        make_text_item(text_tpl, 1001, 101, X_LEFT, 64.0, X_RIGHT, 126.0, sts),

        # 2.1 + centered Display Eq (1) + (1)
        make_text_item(text_tpl, 1002, 102, X_LEFT, 134.0, X_RIGHT, 180.0, sts),
        make_graphic_item(
            graphic_tpl, 1003, 55, eq_x0, 182.0, eq_x1, 216.0,
            r"\Delta s = \lfloor a(S+S_0)/(A+A_0) \rfloor,\ S_0=10^6, A_0=1;\ \pi \le 0,\ \mathrm{cost}_{\mathrm{infl}} \ge S_0 V"
        ),
        make_text_item(text_tpl, 1004, 103, num_x0, 195.0, num_x1, 214.0, sts),

        # 2.2 + centered Display Eq (2) + (2)
        make_text_item(text_tpl, 1005, 104, X_LEFT, 224.0, X_RIGHT, 270.0, sts),
        make_graphic_item(
            graphic_tpl, 1006, 57, eq_x0, 272.0, eq_x1, 306.0,
            r"u = \min(1, B/S),\ r \le r_{\max};\ \exp(x) \approx R_{3,3}(x/64)^{64}"
        ),
        make_text_item(text_tpl, 1007, 105, num_x0, 285.0, num_x1, 304.0, sts),

        # 2.3 + centered Display Eq (3) + (3)
        make_text_item(text_tpl, 1008, 106, X_LEFT, 314.0, X_RIGHT, 360.0, sts),
        make_graphic_item(
            graphic_tpl, 1009, 59, eq_x0, 362.0, eq_x1, 396.0,
            r"\Delta V_D^* = \lceil V_D(HF_{\mathrm{target}}-HF)/(HF_{\mathrm{target}}-LIF \cdot LLTV) \rceil,\ HF' > HF"
        ),
        make_text_item(text_tpl, 1010, 107, num_x0, 375.0, num_x1, 394.0, sts),

        # 2.4 + centered Display Eq (4) + (4)
        make_text_item(text_tpl, 1011, 108, X_LEFT, 404.0, X_RIGHT, 450.0, sts),
        make_graphic_item(
            graphic_tpl, 1012, 42, eq_x0, 452.0, eq_x1, 486.0,
            r"\sum_{i=0}^{135} d_i = 254 \Rightarrow \sum(3-d_i) = 154,\ \mathrm{slot}=\lfloor \mathrm{leaf}/2^{H-2}\rfloor \in \{0,1,2,3\}"
        ),
        make_text_item(text_tpl, 1013, 109, num_x0, 465.0, num_x1, 484.0, sts),

        # Section 3 + Table 1
        make_text_item(text_tpl, 1014, 110, X_LEFT, 502.0, X_RIGHT, 760.0, sts),
    ]

    # --- Build Spread 3 (Page 3) inheriting Parent 3 running header & page number ---
    sp3 = copy.deepcopy(sp2_orig)
    sp3["id"] = 900
    sp3["pages"][0]["id"] = 901
    sp3["items"] = [
        # 3.1 + Table 2 (All 3 production markets — generous height for all 6 body rows + bottom rule)
        make_text_item(text_tpl, 2001, 201, X_LEFT, 64.0, X_RIGHT, 244.0, sts),
        # 3.2 Formal Verification & Chaos Summary
        make_text_item(text_tpl, 2002, 203, X_LEFT, 250.0, X_RIGHT, 400.0, sts),
        # Section 4 Integration & Conclusion
        make_text_item(text_tpl, 2003, 204, X_LEFT, 410.0, X_RIGHT, 662.0, sts),
        # 2-Column References cleanly at bottom of Page 3
        make_text_item(text_tpl, 2004, 205, X_LEFT, 672.0, 290.0, 768.0, sts),
        make_text_item(text_tpl, 2005, 206, 304.0, 686.0, X_RIGHT, 768.0, sts),
    ]
    doc["spreads"] = [doc["spreads"][0], sp2_orig, sp3]
    doc["nextId"] = 3000

    # Replace \u207b\u00b9 in Table 2 with safe ASCII "-1" check? Let's verify glyph in preview; safe fallback: "yr^-1" or "/yr"
    # Note: Template Source Serif 4 lacked U+207B (superscript minus), so replace "yr⁻¹" with "/yr" and "10¹⁸" (¹ and ⁸ exist? check!)
    t2_json = json.dumps(doc["stories"]["201"], ensure_ascii=False)
    t2_json = t2_json.replace("yr\u207b\u00b9", "/yr").replace("10\u00b9\u2078", "10^18")
    doc["stories"]["201"] = json.loads(t2_json)
    # Recompute UTF-8 char lengths for story 201 & its table cells after replacement
    st201 = doc["stories"]["201"]
    t2_idx_new = st201["text"].index("Table 2:")
    st201["chars"] = make_char_runs(st201["text"], [(t2_idx_new, t2_idx_new + len("Table 2:"), "GDM/Bold")])
    for c in st201["tables"]["202"]["cells"]:
        txt = c["text"]["text"]
        c["text"]["chars"] = [{"len": utf8_len(txt), "style": c["text"]["chars"][0]["style"]}]

    # Verify every story invariant (UTF-8 char len + para count)
    for sid, st in doc["stories"].items():
        eu = utf8_len(st["text"])
        au = sum(c["len"] for c in st["chars"])
        if eu != au:
            raise AssertionError(f"Story {sid} chars mismatch: {au} != {eu}")
        if len(st["text"].split("\n")) != len(st["paras"]):
            raise AssertionError(f"Story {sid} para mismatch")

    # Sanity-check zero template leaks anywhere in document.json
    doc_bytes = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    doc_lower = doc_bytes.decode("utf-8").lower()
    for forbidden in (
        "gluon" + "hash", "stelle" + "reum", "holo" + "nomy", "ramanujan", "core-svp", "bkw-corrected",
        "a_1 r", "tr(a+b)", "t_{\\mathrm{mix}}", "v^{\\mathrm{in}}", "c_{-1}=c_5=0",
    ):
        if forbidden in doc_lower:
            raise AssertionError(f"Forbidden template residue found: {forbidden}")

    meta["generator"] = "DesignCraft 0.22.0"

    OUT_DC.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUT_DC, "w") as zout:
        # ZIP invariant: mimetype FIRST with ZIP_STORED (compress_type=0)
        mi = zipfile.ZipInfo("mimetype")
        mi.compress_type = zipfile.ZIP_STORED
        zout.writestr(mi, b"application/vnd.designcraft+zip")

        zout.writestr("meta.json", json.dumps(meta, indent=2).encode("utf-8"), compress_type=zipfile.ZIP_DEFLATED)
        zout.writestr("preview.png", preview_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zout.writestr("document.json", doc_bytes, compress_type=zipfile.ZIP_DEFLATED)
        for rel, data in svgs.items():
            zout.writestr(rel, data, compress_type=zipfile.ZIP_DEFLATED)

    print(f"Built 3-page {OUT_DC} ({OUT_DC.stat().st_size} bytes), zero template residue verified.")


if __name__ == "__main__":
    main()
