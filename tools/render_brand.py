#!/usr/bin/env python3
"""Render every README graphic and every localized README from one source.

Two outputs, one command (``python tools/render_brand.py``):

  * ``docs/img/<lang>/*.svg`` — the graphics, rendered once per language, so an
    English or Chinese reader never gets a Russian screenshot;
  * ``README.md`` / ``README.en.md`` / ``README.zh.md`` — filled from the
    templates in ``docs/brand/``.

Pure stdlib — no rich, no browser, no rasterizer, no network. Nothing here may
grow a dependency: the CI job runs it on a bare ``actions/setup-python``.

Facts are DERIVED, never typed twice: the version comes from the package, and
the tool list is parsed out of the MCP server itself. A tool added to
``server.py`` shows up in the graphic and in every README on the next run, and
one that fits no group aborts the render instead of quietly disappearing.

Constraints that shape the SVGs (GitHub serves README images through camo with
a strict CSP):
  * no external fonts, no <style> blocks, no scripts — presentation attributes
    and inline SMIL/CSS only;
  * generic font stacks, so glyph metrics are approximate: columns sit at
    explicit x positions, never at counted character offsets;
  * decorative glyphs (chevron, checkmark, dots) are drawn as <path>/<circle>,
    never typed, so a missing glyph can never break a layout.

All sample data is SYNTHETIC — no real login, balance, or session value appears.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from html import escape
from itertools import pairwise
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "docs" / "brand"
IMG = ROOT / "docs" / "img"
DATA = ROOT / "docs" / "data"

LANGS = ("ru", "en", "zh")
REPO = "ex3lite/sber-mcp"

MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace"
SANS = "'Helvetica Neue',Arial,sans-serif"

BG, PANEL, PANEL2, LINE = "#0A0C0B", "#101413", "#161B19", "#222926"
TXT, DIM, FAINT = "#E8ECEA", "#7E8884", "#4E5754"
GREEN, GREEN_BRIGHT, GREEN_DIM = "#21A038", "#3ADB6A", "#1B7A2C"
AMBER = "#E9B23C"

# Brand gradient, shared by the banner, the rule, the star line and the
# contributor monograms.
GSTOPS = [(0.0, (0, 140, 255)), (0.28, (0, 176, 200)), (0.52, (26, 170, 62)),
          (0.76, (140, 205, 40)), (1.0, (250, 224, 0))]
GRADIENT = ('<linearGradient id="g" x1="0" y1="0" x2="1" y2="0">'
            '<stop offset="0" stop-color="#008cff"/><stop offset="0.28" stop-color="#00b0c8"/>'
            '<stop offset="0.52" stop-color="#1aaa3e"/><stop offset="0.76" stop-color="#8ccd28"/>'
            '<stop offset="1" stop-color="#fae000"/></linearGradient>')


# ── derived facts ───────────────────────────────────────────────────────────

# Prefix → group key. Order matters: first match wins. A tool matching nothing
# is a hard error, so the docs cannot silently fall behind the server.
TOOL_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("auth", ("sber_setup_", "sber_auth_")),
    ("read", ("sber_products", "sber_operations")),
    ("session", ("sber_session_",)),
    ("mutations", ("sber_card_", "sber_transfer_")),
)
GATED = "sber_transfer_confirm"  # moves real money: never auto-approved


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def version() -> str:
    """The shipped MCP server version, straight from the package."""
    src = _read(ROOT / "mcp" / "sber_unofficial_mcp" / "__init__.py")
    m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', src, re.M)
    if not m:
        raise SystemExit("render_brand: no __version__ in sber_unofficial_mcp/__init__.py")
    return m.group(1)


def tools() -> list[str]:
    """Every MCP tool name, in registration order, parsed from the server module.

    Read from the `_TOOLS` list, not from `async def`: retiring a tool means
    dropping it from `_TOOLS`, and the function usually stays behind. Parsed
    rather than imported so the renderer keeps working with nothing installed —
    CI runs it on a bare Python.
    """
    src = _read(ROOT / "mcp" / "sber_unofficial_mcp" / "server.py")
    block = re.search(r"^_TOOLS\b[^=\n]*=\s*\[(.*?)\n\]", src, re.M | re.S)
    if not block:
        raise SystemExit("render_brand: could not find the _TOOLS list in server.py")
    names = re.findall(r"\bsber_\w+", block.group(1))
    if not names:
        raise SystemExit("render_brand: the _TOOLS list in server.py is empty")
    for name in names:
        if f"async def {name}(" not in src:
            raise SystemExit(f"render_brand: _TOOLS lists {name!r}, but server.py "
                             "defines no such tool")
    return names


def grouped(names: list[str]) -> list[tuple[str, list[str]]]:
    out: dict[str, list[str]] = {key: [] for key, _ in TOOL_GROUPS}
    for name in names:
        for key, prefixes in TOOL_GROUPS:
            if name.startswith(prefixes):
                out[key].append(name)
                break
        else:
            raise SystemExit(
                f"render_brand: tool {name!r} matches no group in TOOL_GROUPS. "
                "Add a prefix there so it appears in the docs."
            )
    return [(key, out[key]) for key, _ in TOOL_GROUPS if out[key]]


# ── svg primitives ──────────────────────────────────────────────────────────

def e(text: object) -> str:
    """Escape a value for use as SVG text content or an attribute."""
    return escape(str(text), quote=True)


def head(w: int, h: int, *, font: str = MONO, defs: str = "") -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
            f'width="{w}" height="{h}" font-family="{font}">\n'
            '<defs><pattern id="grid" width="48" height="48" patternUnits="userSpaceOnUse">'
            f'<path d="M47.5 0V48" stroke="{PANEL2}" stroke-width="1"/></pattern>'
            f'{defs}</defs>')


def frame(w: int, h: int, grid: bool = False) -> str:
    out = f'<rect width="{w}" height="{h}" rx="16" fill="{BG}"/>'
    if grid:
        out += f'\n<rect width="{w}" height="{h}" rx="16" fill="url(#grid)"/>'
    return out + f'\n<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="16" fill="none" stroke="{LINE}"/>'


def num(v: float) -> str:
    """Coordinate as short text: 3.83, not 3.8249999999999997."""
    return f"{round(v, 2):g}"


def check(x: float, y: float, c: str = GREEN_BRIGHT, s: float = 1) -> str:
    return (f'<path d="M{num(x)} {num(y)} l{num(4.5 * s)} {num(4.5 * s)} l{num(8 * s)} {num(-9 * s)}" '
            f'fill="none" stroke="{c}" stroke-width="{num(2.2 * s)}" '
            'stroke-linecap="round" stroke-linejoin="round"/>')


def chev(x: float, y: float, c: str = GREEN) -> str:
    return (f'<path d="M{x} {y - 7} l7 7 l-7 7" fill="none" stroke="{c}" stroke-width="2.4" '
            'stroke-linecap="round" stroke-linejoin="round"/>')


def win(x: int, y: int, w: int, h: int, title: str) -> str:
    """Terminal window chrome: rounded frame, hairline title bar, neutral dots."""
    dots = "".join(f'<circle cx="{x + 22 + i * 18}" cy="{y + 22}" r="5" fill="#262C29"/>' for i in range(3))
    return (f'<rect x="{x + .5}" y="{y + .5}" width="{w - 1}" height="{h - 1}" rx="13" fill="{BG}" stroke="{LINE}"/>\n'
            f'<path d="M{x} {y + 44}h{w}" stroke="{LINE}"/>\n{dots}\n'
            f'<text x="{x + w / 2}" y="{y + 27}" font-size="13" fill="{DIM}" text-anchor="middle" '
            f'letter-spacing="0.4">{e(title)}</text>')


def eyebrow(x: int, y: int, text: str) -> str:
    return f'<text x="{x}" y="{y}" font-size="13" letter-spacing="3.2" fill="{DIM}">{e(text)}</text>'


def n_(label: str, ctx: dict) -> str:
    """Fill the {n} tool-count placeholder used by a few labels."""
    return label.replace("{n}", str(ctx["tool_count"]))


def gcolor(t: float) -> str:
    """Hex colour at position t along the brand gradient."""
    t = max(0.0, min(1.0, t))
    for (a, ca), (b, cb) in pairwise(GSTOPS):
        if a <= t <= b:
            k = 0.0 if b == a else (t - a) / (b - a)
            r, g, bl = (round(ca[i] + (cb[i] - ca[i]) * k) for i in range(3))
            return f"#{r:02x}{g:02x}{bl:02x}"
    return "#8ccd28"


def fmt_int(n: int) -> str:
    s, out = str(int(n)), ""
    while len(s) > 3:
        out, s = " " + s[-3:] + out, s[:-3]
    return s + out


# ── assets ──────────────────────────────────────────────────────────────────

def banner(t: dict, ctx: dict) -> str:
    """Animated wordmark. CSS @keyframes inside the file play on GitHub (camo
    passes the bytes through; only external refs are blocked).

    Motion, in order: staggered fade-in, the gradient rule draws and a shine
    travels along it, a one-shot scanline on load, then the wordmark tail swaps
    MCP <-> SDK with the install command in sync. UNOFFICIAL pulses throughout.
    prefers-reduced-motion freezes everything at the MCP state.
    """
    ver, meta = ctx["version"], n_(t["banner_meta"], ctx)
    css = (
        ".tok{transform-box:fill-box;transform-origin:center;animation:swap 8s cubic-bezier(.62,.03,.2,1) infinite}"
        ".tok.b{animation-delay:-4s}"
        "@keyframes swap{0%{opacity:0;transform:translateY(34px) scale(.9)}7%{opacity:1;transform:translateY(0) scale(1)}"
        "43%{opacity:1;transform:translateY(0) scale(1)}50%{opacity:0;transform:translateY(-34px) scale(.9)}"
        "100%{opacity:0;transform:translateY(-34px) scale(.9)}}"
        ".cmd{animation:swapc 8s cubic-bezier(.5,.1,.2,1) infinite}.cmd.b{animation-delay:-4s}"
        "@keyframes swapc{0%{opacity:0;transform:translateY(9px)}7%{opacity:1;transform:translateY(0)}"
        "43%{opacity:1;transform:translateY(0)}50%{opacity:0;transform:translateY(-9px)}"
        "100%{opacity:0;transform:translateY(-9px)}}"
        ".rule{transform-box:fill-box;transform-origin:left center;transform:scaleX(0);"
        "animation:draw 1s .3s cubic-bezier(.2,.8,.2,1) forwards}@keyframes draw{to{transform:scaleX(1)}}"
        ".shine{transform:translateX(-160px);animation:shineMove 4.4s 1.5s ease-in-out infinite}"
        "@keyframes shineMove{0%{transform:translateX(-160px)}55%{transform:translateX(1150px)}"
        "100%{transform:translateX(1150px)}}"
        ".scan{transform:translateY(-320px);animation:scan 1.5s .1s ease-out forwards}"
        "@keyframes scan{to{transform:translateY(320px)}}"
        ".unof{animation:unof 3s ease-in-out infinite}"
        "@keyframes unof{0%,100%{stroke-opacity:.55}50%{stroke-opacity:1}}"
        ".fade{opacity:0;animation:fade .7s ease forwards}.f1{animation-delay:.15s}"
        "@keyframes fade{to{opacity:1}}"
        "@media (prefers-reduced-motion:reduce){"
        ".tok,.cmd,.rule,.shine,.scan,.unof,.fade{animation:none}"
        ".tok.a,.cmd.a,.fade{opacity:1;transform:none}.tok.b,.cmd.b{opacity:0}"
        ".rule{transform:none}.scan{display:none}}"
    )
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 300" width="1200" height="300" font-family="{SANS}">
<defs>
{GRADIENT}
<linearGradient id="sh" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset="0.5" stop-color="#fff" stop-opacity="0.85"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
<linearGradient id="scanG" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#008cff" stop-opacity="0"/><stop offset="0.46" stop-color="#00b0c8" stop-opacity="0.10"/><stop offset="0.5" stop-color="#8ccd28" stop-opacity="0.18"/><stop offset="0.54" stop-color="#8ccd28" stop-opacity="0"/></linearGradient>
<clipPath id="card"><rect x="0.5" y="0.5" width="1199" height="299" rx="16"/></clipPath>
<clipPath id="ruleClip"><rect x="64" y="216" width="1072" height="3" rx="1.5"/></clipPath>
<style>{css}</style>
</defs>
<rect x="0.5" y="0.5" width="1199" height="299" rx="16" fill="#08090A" stroke="#1A1C1E"/>
<g clip-path="url(#card)"><rect class="scan" x="0" y="0" width="1200" height="300" fill="url(#scanG)"/></g>
<g class="fade f1">
<text x="64" y="64" font-size="19" letter-spacing="4" fill="{DIM}">{e(t["banner_eyebrow"])}</text>
<text x="64" y="93" font-size="15" fill="{FAINT}" font-family="{MONO}">{e(t["banner_tagline"])}</text>
</g>
<g class="fade f1">
<g class="unof" stroke="{AMBER}" stroke-opacity="0.55"><rect x="980.5" y="46.5" width="156" height="35" rx="17.5" fill="{AMBER}" fill-opacity="0.1"/></g>
<path d="M1000 71 l7 -12.5 7 12.5 z M1007 62.2 v4.6 M1007 68.6 v1.4" fill="none" stroke="#F0B93A" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>
<text x="1022" y="70" font-size="13" font-weight="700" letter-spacing="2.5" fill="#F0B93A" font-family="{MONO}">UNOFFICIAL</text>
</g>
<text x="62" y="192" font-size="96" font-weight="800" letter-spacing="-2" fill="url(#g)">SBER-</text>
<g class="tok a">
<text x="356" y="192" font-size="96" font-weight="800" letter-spacing="-2" fill="#F4F6F5">MCP</text>
<text x="596" y="192" font-size="96" font-weight="700" letter-spacing="-2" font-family="{MONO}"><tspan fill="{FAINT}">[</tspan><tspan fill="#8ccd28">{e(ver)}</tspan><tspan fill="{FAINT}">]</tspan></text>
</g>
<g class="tok b" opacity="0">
<text x="356" y="192" font-size="96" font-weight="800" letter-spacing="-2" fill="#F4F6F5">SDK</text>
<text x="568" y="192" font-size="96" font-weight="700" letter-spacing="-2" font-family="{MONO}"><tspan fill="{FAINT}">[</tspan><tspan fill="#8ccd28">{e(ver)}</tspan><tspan fill="{FAINT}">]</tspan></text>
</g>
<rect class="rule" x="64" y="216" width="1072" height="3" rx="1.5" fill="url(#g)"/>
<g clip-path="url(#ruleClip)"><rect class="shine" x="0" y="214" width="150" height="7" fill="url(#sh)"/></g>
<rect x="64.5" y="240.5" width="439" height="41" rx="11" fill="#0A0E0D" stroke="url(#g)" stroke-opacity="0.5"/>
<path d="M86 254 l7 7 -7 7" fill="none" stroke="#8ccd28" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
<g font-family="{MONO}" font-size="15">
<text class="cmd a" x="108" y="266"><tspan fill="#8ccd28" font-weight="700">uv</tspan><tspan fill="{DIM}"> tool install </tspan><tspan fill="{TXT}">sber-unofficial-mcp</tspan></text>
<text class="cmd b" x="108" y="266" opacity="0"><tspan fill="#8ccd28" font-weight="700">uv</tspan><tspan fill="{DIM}"> add </tspan><tspan fill="{TXT}">sber-unofficial-sdk</tspan></text>
</g>
<g stroke="#3D453F" stroke-width="1.4" fill="none"><rect x="470" y="255" width="10" height="10" rx="2"/><path d="M477 255 v-1.6 a2 2 0 0 0 -2 -2 h-6 a2 2 0 0 0 -2 2 v6 a2 2 0 0 0 2 2 h1.6"/></g>
<text x="1136" y="267" font-size="15" fill="#5A625E" text-anchor="end" font-family="{MONO}">{e(meta)}</text>
</svg>'''


def hero_login(t: dict, ctx: dict) -> str:
    out = head(1200, 480) + f'\n<rect width="1200" height="480" rx="14" fill="{BG}"/>\n'
    out += win(0, 0, 1200, 480, "sber-unofficial-mcp login")
    out += (f'\n<text x="40" y="96" font-size="18" fill="{GREEN}">$</text>'
            f'<text x="64" y="96" font-size="18" fill="{TXT}">sber-unofficial-mcp login</text>')
    for i, (label, value, masked) in enumerate(t["login_rows"]):
        y = 146 + i * 38
        out += (f'\n{chev(44, y - 6)}'
                f'<text x="70" y="{y}" font-size="17" font-weight="700" fill="{TXT}">{e(label)}</text>'
                f'<text x="420" y="{y}" font-size="17" fill="{DIM if masked else TXT}">{e(value)}</text>')
    # Label and path share one <text>: tspans flow inline, so a longer
    # translation pushes the path along instead of colliding with it.
    out += f'''
<rect x="40.5" y="356.5" width="1119" height="53" rx="9" fill="{GREEN}" fill-opacity="0.09" stroke="{GREEN}" stroke-opacity="0.42"/>
{check(64, 381)}
<text x="94" y="389" font-size="17"><tspan font-weight="700" fill="{GREEN_BRIGHT}">{e(t["login_saved"])}</tspan><tspan fill="{DIM}">  ~/.config/sber-mcp/profiles/default.json</tspan></text>
<text x="1136" y="389" font-size="14" fill="{GREEN_DIM}" text-anchor="end">mode 0600</text>
<text x="40" y="446" font-size="14" fill="{FAINT}">{e(t["login_note"])}</text>
</svg>'''
    return out


def status(t: dict, ctx: dict) -> str:
    out = head(760, 336) + f'\n<rect width="760" height="336" rx="14" fill="{BG}"/>\n'
    out += win(0, 0, 760, 336, "sber-unofficial-mcp status")
    for i, (label, value, ok) in enumerate(t["status_rows"]):
        y = 92 + i * 34
        colour = GREEN_BRIGHT if ok else TXT
        bold = ' font-weight="700"' if ok else ""
        out += (f'\n<text x="296" y="{y}" font-size="15" fill="{DIM}" text-anchor="end">{e(label)}</text>'
                f'<text x="{344 if ok else 320}" y="{y}" font-size="15" fill="{colour}"{bold}>{e(value)}</text>')
        if ok:
            out += check(318, y - 9, GREEN_BRIGHT, 0.85)
    out += f'''
<path d="M32 284h696" stroke="{LINE}"/>
<text x="32" y="314" font-size="14" fill="{GREEN}">{e(t["status_footer"])}</text>
</svg>'''
    return out


def _band(y: int, h: int, label: str, sub: str, accent: bool) -> str:
    out = f'<rect x="60.5" y="{y + .5}" width="1079" height="{h - 1}" rx="12" fill="{PANEL}" stroke="{LINE}"/>'
    if accent:
        out += f'\n<path d="M61 {y + 14}v{h - 28}" stroke="{GREEN}" stroke-width="3" stroke-linecap="round"/>'
    return out + (f'\n<text x="96" y="{y + 42}" font-size="20" font-weight="700" letter-spacing="1.4" fill="{TXT}">{e(label)}</text>'
                  f'\n<text x="96" y="{y + 70}" font-size="14" fill="{DIM}">{e(sub)}</text>')


def _arrow(y1: int, y2: int) -> str:
    return (f'<path d="M140 {y1}V{y2 - 9}" stroke="#3A423E" stroke-width="2"/>'
            f'<path d="M140 {y2} l-6 -10 h12 z" fill="#3A423E"/>')


def _chip(x: int, w: int, label: str) -> str:
    return (f'<rect x="{x + .5}" y="344.5" width="{w}" height="34" rx="8" fill="{PANEL2}" stroke="{LINE}"/>'
            f'<text x="{x + w / 2}" y="366" font-size="13" fill="#C9CFCB" text-anchor="middle">{e(label)}</text>')


def flow(t: dict, ctx: dict) -> str:
    chips, x = "", 96
    for label, w in t["flow_chips"]:
        chips += _chip(x, w, label) + "\n"
        x += w + 16
    return head(1200, 600) + f'''
{frame(1200, 600, grid=True)}
{eyebrow(60, 52, t["flow_eyebrow"])}
{_band(76, 100, t["flow_agent"], t["flow_agent_sub"], False)}
{_arrow(176, 250)}
<text x="176" y="207" font-size="15" fill="{TXT}">{e(t["flow_calls"])}</text>
<text x="176" y="233" font-size="15"><tspan fill="{AMBER}">{e(t["flow_never"])}</tspan><tspan fill="{DIM}">  {e(t["flow_never_list"])}</tspan></text>
{_band(256, 144, t["flow_server"], t["flow_server_sub"], True)}
{chips}{_arrow(400, 474)}
<text x="176" y="431" font-size="15" fill="{TXT}">{e(t["flow_https"])}</text>
<text x="176" y="457" font-size="15" fill="{DIM}">{e(t["flow_https_sub"])}</text>
{_band(480, 84, t["flow_bank"], t["flow_bank_sub"], False)}
</svg>'''


def tools_svg(t: dict, ctx: dict) -> str:
    groups = ctx["groups"]
    cols, gap = 2, 31
    grid = [groups[i:i + cols] for i in range(0, len(groups), cols)]

    # Panel height is computed, never a constant: a group that grows by one tool
    # has to grow its panel, or the new name would be drawn past the panel edge
    # and outside the viewBox — silently dropping the very tool this diagram
    # exists to advertise. A row is as tall as its fullest group.
    heights = [79 + 32 * max(len(items) for _, items in row) for row in grid]
    tops, y = [], 104
    for h in heights:
        tops.append(y)
        y += h + gap
    height = y - gap + 1

    out = head(1200, height) + f'''
{frame(1200, height)}
{eyebrow(40, 58, n_(t["tools_eyebrow"], ctx))}
<text x="1146" y="58" font-size="13" letter-spacing="1.2" fill="{AMBER}" text-anchor="end">{e(t["tools_gated_note"])}</text>
<circle cx="1160" cy="54" r="3.5" fill="{AMBER}"/>'''
    for gi, (key, items) in enumerate(groups):
        x = 40 + (gi % cols) * 580
        y = tops[gi // cols]
        panel_h = heights[gi // cols]
        out += f'''
<rect x="{x + .5}" y="{y + .5}" width="539" height="{panel_h - 1}" rx="12" fill="{PANEL}" stroke="{LINE}"/>
<text x="{x + 24}" y="{y + 34}" font-size="12" letter-spacing="2.4" fill="{GREEN_BRIGHT}">{e(t["tool_groups"][key])}</text>
<text x="{x + 515}" y="{y + 34}" font-size="12" fill="{FAINT}" text-anchor="end">{len(items)}</text>
<path d="M{x + 24} {y + 50}h491" stroke="{LINE}"/>'''
        for i, tool in enumerate(items):
            iy = y + 82 + i * 32
            gated = tool == GATED
            out += (f'\n<circle cx="{x + 30}" cy="{iy - 5}" r="3" fill="{AMBER if gated else GREEN_DIM}"/>'
                    f'<text x="{x + 46}" y="{iy}" font-size="15" fill="{AMBER if gated else TXT}">{e(tool)}</text>')
            if gated:
                out += (f'<text x="{x + 515}" y="{iy}" font-size="12" fill="{AMBER}" '
                        f'text-anchor="end">{e(t["tools_money"])}</text>')
    return out + "\n</svg>"


def agent_chat(t: dict, ctx: dict) -> str:
    """A looping 10s SMIL replay of one agent turn: the question types in, the
    agent thinks, calls sber_products(), and the product table lands row by row.
    """
    def step(begin: float, body: str) -> str:
        k = f'values="0;0;1;1;0" keyTimes="0;{begin:.3f};{begin + 0.018:.3f};0.95;1" dur="10s" repeatCount="indefinite"'
        return (f'<g opacity="0"><animate attributeName="opacity" {k}/>'
                f'<animateTransform attributeName="transform" type="translate" '
                f'values="0 12;0 12;0 0;0 0;0 12" keyTimes="0;{begin:.3f};{begin + 0.018:.3f};0.95;1" '
                f'dur="10s" repeatCount="indefinite"/>{body}</g>')

    rows = ""
    for i, (name, mask, amount) in enumerate(t["chat_products"]):
        y = 274 + i * 34
        rows += step(0.42 + i * 0.04, (
            f'<text x="64" y="{y}" font-size="15" font-weight="700" fill="{TXT}">{e(name)}</text>'
            f'<text x="440" y="{y}" font-size="15" fill="{DIM}">{e(mask)}</text>'
            f'<text x="936" y="{y}" font-size="15" font-weight="700" fill="{GREEN_BRIGHT}" '
            f'text-anchor="end">{e(amount)}</text>'))
    total = t["chat_total_amount"]
    dots = "".join(
        f'<circle cx="{168 + i * 15}" cy="113" r="4" fill="#8ccd28">'
        f'<animate attributeName="opacity" values="0.25;1;0.25" dur="0.9s" begin="{i * 0.2}s" '
        f'repeatCount="indefinite"/></circle>' for i in range(3))
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 530" width="1000" height="530" font-family="{SANS}">
<defs><clipPath id="qc"><rect x="40" y="50" width="640" height="40"><animate attributeName="width" values="0;640;640;640;0" keyTimes="0;0.12;0.9;0.965;1" dur="10s" repeatCount="indefinite"/></rect></clipPath></defs>
<rect x="0.5" y="0.5" width="999" height="529" rx="14" fill="{BG}" stroke="{LINE}"/>
<g clip-path="url(#qc)"><path d="M40 63 l7 7 -7 7" fill="none" stroke="{GREEN_BRIGHT}" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/><text x="64" y="76" font-size="17" font-weight="700" fill="{TXT}">{e(t["chat_question"])}</text></g>
<rect x="64" y="61" width="2.5" height="20" fill="#8ccd28" opacity="0"><animateTransform attributeName="transform" type="translate" values="0 0;576 0;576 0;0 0" keyTimes="0;0.12;0.15;0.151" dur="10s" repeatCount="indefinite"/><animate attributeName="opacity" values="1;1;0;0;1" keyTimes="0;0.15;0.17;0.96;1" dur="10s" repeatCount="indefinite"/></rect>
<g opacity="0"><animate attributeName="opacity" values="0;0;1;1;0;0" keyTimes="0;0.15;0.16;0.28;0.29;1" dur="10s" repeatCount="indefinite"/><text x="40" y="118" font-size="14" fill="{DIM}">{e(t["chat_thinking"])}</text>{dots}</g>
{step(0.310, f'<circle cx="46" cy="123" r="6" fill="{GREEN}"/><text x="64" y="129" font-size="16" font-weight="700" fill="{TXT}">sber_products</text><text x="196" y="129" font-size="16" fill="{FAINT}">()</text>')}
{step(0.350, f'<text x="64" y="160" font-size="14" fill="{DIM}">└  {e(t["chat_received"])}</text>')}
{step(0.380, f'<rect x="40.5" y="192.5" width="919" height="214" rx="11" fill="{PANEL}" stroke="{LINE}"/><text x="64" y="224" font-size="12" letter-spacing="2.4" fill="{GREEN_BRIGHT}">{e(t["chat_products_title"])}</text><path d="M64 240h872" stroke="{LINE}"/>')}
{rows}{step(0.550, f'<path d="M64 358h872" stroke="{LINE}"/><text x="64" y="388" font-size="15" fill="{DIM}">{e(t["chat_total"])}</text><text x="936" y="388" font-size="16" font-weight="700" fill="{GREEN_BRIGHT}" text-anchor="end">{e(total)}</text>')}
{step(0.600, f'<text x="40" y="452" font-size="17"><tspan fill="{TXT}">{e(t["chat_answer"])}</tspan><tspan font-weight="700" fill="{GREEN_BRIGHT}"> {e(total)}</tspan></text>')}
{step(0.640, f'<text x="40" y="494" font-size="13" fill="{FAINT}">{e(t["chat_footnote"])}</text>')}
</svg>'''


# ── data-driven assets (rendered only when real data is present) ─────────────

def _load(name: str) -> list | None:
    """Read docs/data/<name>.json, or None when it is absent or unusable.

    Nothing is ever invented here: with no data file the caller drops the whole
    section from the README rather than shipping a made-up chart.
    """
    path = DATA / f"{name}.json"
    if not path.exists():
        return None
    try:
        rows = json.loads(_read(path))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(rows, list):
        return None
    # Keep only rows shaped the way the renderers expect. A half-written or
    # rate-limited API response must degrade to "no chart", never to a crash
    # that takes down the whole scheduled render.
    rows = [r for r in rows if isinstance(r, dict)]
    return rows or None


def star_history(t: dict, ctx: dict) -> str | None:
    rows = _load("stars")
    if not rows or len(rows) < 2:
        return None
    try:
        stars = [int(r.get("stars", 0)) for r in rows]
    except (TypeError, ValueError):
        return None
    n, mx = len(stars), max(stars) or 1
    x0, y0, pw, ph = 96, 70, 1008, 200
    base = y0 + ph
    xf = lambda i: x0 + i / (n - 1) * pw            # noqa: E731 - local plotting shorthand
    yf = lambda s: base - s / mx * ph               # noqa: E731
    line, area = "", f"M{x0} {base}"
    for i, s in enumerate(stars):
        xx, yy = f"{xf(i):.1f}", f"{yf(s):.1f}"
        line += ("L" if i else "M") + xx + " " + yy + " "
        area += f" L{xx} {yy}"
    area += f" L{xf(n - 1):.1f} {base} Z"
    grid = ""
    for v in sorted({0, mx // 4, mx // 2, (3 * mx) // 4, mx}):
        yy = yf(v)
        grid += (f'<line x1="{x0}" y1="{yy:.1f}" x2="{x0 + pw}" y2="{yy:.1f}" stroke="{PANEL2}"/>'
                 f'<text x="{x0 - 12}" y="{yy + 4:.1f}" font-size="12" fill="{FAINT}" text-anchor="end" '
                 f'font-family="{MONO}">{fmt_int(v)}</text>')
    xlab = ""
    if any(r.get("date") for r in rows):
        for j in sorted({0, n // 4, n // 2, (3 * n) // 4, n - 1}):
            d = (rows[j].get("date") or "").replace("-", "·")
            xlab += (f'<text x="{xf(j):.1f}" y="{base + 26}" font-size="12" fill="{FAINT}" '
                     f'text-anchor="middle" font-family="{MONO}">{e(d)}</text>')
    ex, ey = f"{xf(n - 1):.1f}", f"{yf(stars[-1]):.1f}"
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 340" width="1200" height="340" font-family="{SANS}">'
            f'<defs>{GRADIENT}'
            '<linearGradient id="af" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1aaa3e" stop-opacity="0.30"/><stop offset="1" stop-color="#1aaa3e" stop-opacity="0"/></linearGradient>'
            '</defs>'
            f'<rect x="0.5" y="0.5" width="1199" height="339" rx="16" fill="{BG}" stroke="{LINE}"/>'
            f'<text x="40" y="44" font-size="13" letter-spacing="3.2" fill="{DIM}" font-family="{MONO}">{e(t["stars_title"])} · {REPO}</text>'
            f'<text x="1160" y="44" font-size="13" fill="#8ccd28" text-anchor="end" font-family="{MONO}">{fmt_int(stars[-1])} ★</text>'
            f'{grid}{xlab}'
            f'<path d="{area}" fill="url(#af)" opacity="0"><animate attributeName="opacity" from="0" to="1" dur="0.8s" begin="1.1s" fill="freeze"/></path>'
            f'<path d="{line.strip()}" fill="none" stroke="url(#g)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" stroke-dasharray="3000" stroke-dashoffset="3000"><animate attributeName="stroke-dashoffset" from="3000" to="0" dur="1.8s" begin="0.2s" fill="freeze" calcMode="spline" keyTimes="0;1" keySplines="0.3 0 0.2 1"/></path>'
            f'<circle cx="{ex}" cy="{ey}" r="6" fill="#fae000" opacity="0"><animate attributeName="opacity" values="0;1" dur="0.3s" begin="1.9s" fill="freeze"/><animate attributeName="r" values="6;9;6" dur="2.4s" begin="1.9s" repeatCount="indefinite"/></circle>'
            '</svg>')


def contributors(t: dict, ctx: dict) -> str | None:
    rows = _load("contributors")
    if not rows:
        return None
    data = [(str(r["login"]), int(r.get("contributions", 0)))
            for r in rows if str(r.get("login") or "").strip()][:20]
    if not data:
        return None
    cols, rh, top = 10, 132, 64
    cw = 1200 / cols
    height = top + ((len(data) + cols - 1) // cols) * rh + 20
    m = max(1, len(data) - 1)
    chips = ""
    for i, (login, ncommits) in enumerate(data):
        cx = (i % cols) * cw + cw / 2
        cy = top + (i // cols) * rh + 40
        col = gcolor(i / m)
        disp = "@" + (login[:10] + "…" if len(login) > 11 else login)
        chips += (f'<g><circle cx="{cx:.1f}" cy="{cy}" r="26" fill="#0E1211" stroke="{col}" stroke-width="2"/>'
                  f'<text x="{cx:.1f}" y="{cy + 7}" font-size="22" font-weight="800" fill="{col}" '
                  f'text-anchor="middle">{e(login[0].upper())}</text>'
                  f'<text x="{cx:.1f}" y="{cy + 46}" font-size="12" fill="#C9CFCB" text-anchor="middle" '
                  f'font-family="{MONO}">{e(disp)}</text>'
                  f'<text x="{cx:.1f}" y="{cy + 63}" font-size="11" fill="#5A625E" text-anchor="middle" '
                  f'font-family="{MONO}">{ncommits} {e(t["contrib_commits"])}</text></g>')
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 {height}" width="1200" height="{height}" font-family="{SANS}">'
            f'<rect x="0.5" y="0.5" width="1199" height="{height - 1}" rx="16" fill="{BG}" stroke="{LINE}"/>'
            # The count is the real one, never a round "TOP 20" over a shorter list.
            f'<text x="40" y="42" font-size="13" letter-spacing="3.2" fill="{DIM}" font-family="{MONO}">{e(t["contrib_title"])} · {len(data)}</text>'
            f'<text x="1160" y="42" font-size="13" fill="{FAINT}" text-anchor="end" font-family="{MONO}">github.com/{REPO}/graphs/contributors</text>'
            f'{chips}</svg>')


ASSETS = {
    "banner": banner,
    "hero-login": hero_login,
    "status": status,
    "flow": flow,
    "tools": tools_svg,
    "agent-chat": agent_chat,
    "star-history": star_history,
    "contributors": contributors,
}


# ── README generation ───────────────────────────────────────────────────────

PLACEHOLDER = re.compile(r"\{\{(\w+)\}\}")
# {{NAME}} rather than str.format or string.Template: the READMEs are full of
# JSON braces and shell $-signs that either of those would trip over.

README_NAME = {"ru": "README.md", "en": "README.en.md", "zh": "README.zh.md"}
NAV_LABEL = {"ru": "Русский", "en": "English", "zh": "中文"}


def nav(lang: str) -> str:
    """Language switcher — current language bold and unlinked, others linked."""
    parts = []
    for other in LANGS:
        label = NAV_LABEL[other]
        parts.append(f"<b>{label}</b>" if other == lang
                     else f'<a href="{README_NAME[other]}">{label}</a>')
    return " · ".join(parts)


def tool_list_md(names: list[str]) -> str:
    """The tool names as one compact run of inline code, collapsing the shared
    prefixes the way a human would write them (auth_start/continue/...)."""
    out, i = [], 0
    while i < len(names):
        name = names[i]
        stem = name.rsplit("_", 1)[0]
        run = [name]
        while i + len(run) < len(names) and names[i + len(run)].rsplit("_", 1)[0] == stem:
            run.append(names[i + len(run)])
        if len(run) > 1:
            tails = "/".join(n.rsplit("_", 1)[1] for n in run)
            out.append(f"`{stem}_{tails}`")
        else:
            out.append(f"`{name}`")
        i += len(run)
    return ", ".join(out)


def render_readme(lang: str, t: dict, ctx: dict, rendered: set[str]) -> str:
    tmpl = _read(BRAND / f"readme.{lang}.md")
    img = f"docs/img/{lang}"

    def section(key: str, asset: str, width: int) -> str:
        """A whole optional section, or nothing at all when its data is absent."""
        if asset not in rendered:
            return ""
        return (f'\n## {t[key + "_heading"]}\n\n'
                f'<p align="center"><img src="{img}/{asset}.svg" '
                f'alt="{escape(t[key + "_alt"], quote=True)}" width="{width}"></p>\n\n'
                f'<p align="center"><sub>{t[key + "_note"]}</sub></p>\n')

    vals = {
        "VERSION": ctx["version"],
        "TOOL_COUNT": str(ctx["tool_count"]),
        "TOOL_LIST": tool_list_md(ctx["tools"]),
        "IMG": img,
        "LANG_NAV": nav(lang),
        "REPO": REPO,
        "STARS_SECTION": section("stars", "star-history", 900),
        "CONTRIBUTORS_SECTION": section("contrib", "contributors", 900),
    }
    missing = {m.group(1) for m in PLACEHOLDER.finditer(tmpl)} - vals.keys()
    if missing:
        raise SystemExit(f"render_brand: readme.{lang}.md uses unknown placeholder(s): "
                         + ", ".join(sorted(missing)))
    body = PLACEHOLDER.sub(lambda m: vals[m.group(1)], tmpl)
    # The banner is added here, not kept in the template: a template that
    # documented its own {{PLACEHOLDERS}} would have them substituted away.
    banner_note = (f"<!-- Generated by tools/render_brand.py from docs/brand/readme.{lang}.md — "
                   f"do not edit this file; edit the template and re-run the script. -->\n")
    return banner_note + body.strip("\n") + "\n"


# ── entry point ─────────────────────────────────────────────────────────────

def build() -> tuple[dict[str, str], dict]:
    """Every generated file as {repo-relative path: content}, plus the facts.

    Pure: touches no disk beyond reading its own inputs, so the test suite can
    compare against the committed tree without writing to it.
    """
    content = tomllib.loads(_read(BRAND / "content.toml"))
    names = tools()
    if GATED not in names:
        raise SystemExit(
            f"render_brand: {GATED!r} is no longer a registered tool. It is the one "
            "that moves real money, and the graphics flag it as such — point GATED at "
            "its new name and update every README that names it in prose."
        )
    ctx = {"version": version(), "tools": names, "tool_count": len(names),
           "groups": grouped(names)}

    out: dict[str, str] = {}
    for lang in LANGS:
        if lang not in content:
            raise SystemExit(f"render_brand: content.toml has no [{lang}] block")
        t = content[lang]
        rendered: set[str] = set()
        for name, render in ASSETS.items():
            svg = render(t, ctx)
            if svg is None:            # no data for this asset — it is not shipped
                continue
            out[f"docs/img/{lang}/{name}.svg"] = svg.rstrip("\n") + "\n"
            rendered.add(name)
        out[README_NAME[lang]] = render_readme(lang, t, ctx, rendered)
    return out, ctx


def main() -> int:
    files, ctx = build()

    # Drop an asset that used to be generated but no longer is — otherwise a
    # chart would linger in the tree after its data file was removed.
    for lang in LANGS:
        for stale in sorted((IMG / lang).glob("*.svg")):
            if stale.relative_to(ROOT).as_posix() not in files:
                stale.unlink()
                print(f"removed {stale.relative_to(ROOT)}")

    for rel, text in files.items():
        path = ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    svgs = sum(1 for k in files if k.endswith(".svg"))
    print(f"wrote {svgs} svg + {len(files) - svgs} README "
          f"· version {ctx['version']} · {ctx['tool_count']} tools")
    return 0


if __name__ == "__main__":
    sys.exit(main())
