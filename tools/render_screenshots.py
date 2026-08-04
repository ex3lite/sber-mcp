#!/usr/bin/env python3
"""Render the documentation screenshots as self-contained SVGs.

All data here is SYNTHETIC — no real login, balances, or session values ever
appear. Regenerate with: ``uv run --with rich python tools/render_screenshots.py``.
"""

from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich import box
from rich.terminal_theme import DIMMED_MONOKAI

import sber_unofficial.mcp_server as m

OUT = Path(__file__).resolve().parents[1] / "docs" / "mcp" / "img"
GREEN = m.SBER_GREEN
Q = f"[bold {GREEN}]◗[/]"


def _banner(c: Console) -> None:
    rows = m._SBER_FIGLET.strip("\n").split("\n")
    h = max(1, len(rows) - 1)
    w = max(1, max(len(r) for r in rows) - 1)
    block = Text()
    for y, row in enumerate(rows):
        for x, ch in enumerate(row):
            block.append(ch, style=f"bold {m._grad(0.66 * (y / h) + 0.34 * (x / w))}")
        block.append("\n")
    c.print(block, end="")
    c.print(m._gradient_line("u n o f f i c i a l"))


def _login(c: Console) -> None:
    _banner(c)
    c.print()
    c.print(f"{Q} [bold]Login method[/]  Phone")
    c.print(f"{Q} [bold]Phone number[/]  +7 900 000-00-11")
    c.print(f"{Q} [bold]Password[/]  {'*' * 12}")
    c.print(f"{Q} [bold]SMS code[/]  *****")
    c.print(f"{Q} [bold]New PIN (5 digits)[/]  *****")
    c.print(f"{Q} [bold]Repeat PIN[/]  *****")
    c.print(f"[bold {GREEN}]✓ Profile saved: ~/.config/sber-mcp/profiles/default.json[/]")


def _status(c: Console) -> None:
    table = Table(box=box.ROUNDED, border_style=GREEN, show_header=False,
                  title="Status", title_style=f"bold {GREEN}")
    table.add_column(justify="right", style="bold")
    table.add_column()
    rows = [
        ("State dir", "~/.config/sber-mcp", "white"),
        ("Profile", "default", "white"),
        ("Saved session", "present", GREEN),
        ("Deviceprint", "present", GREEN),
        ("Antifraud deviceprint", "present", GREEN),
        ("Transfers / mutations", "available", GREEN),
    ]
    for label, value, color in rows:
        table.add_row(label, f"[{color}]{value}[/{color}]")
    c.print(table)
    c.print(f"[{GREEN}]→ Ready. Connect it to Claude / Codex / Cursor.[/]")


def _chat(c: Console) -> None:
    c.print(f"[bold {GREEN}]›[/] [bold]Сколько сейчас на моих картах и счетах?[/]\n")
    c.print(f"[bold {GREEN}]⏺[/] [bold]sber_products[/][dim]()[/]")
    c.print("[dim]  ⎿  получено 3 продукта[/]\n")

    table = Table(box=box.ROUNDED, border_style=GREEN, show_header=False,
                  title="Продукты", title_style=f"bold {GREEN}", pad_edge=False)
    table.add_column(style="bold", no_wrap=True)
    table.add_column(style="dim", no_wrap=True)
    table.add_column(justify="right", style=f"bold {GREEN}", no_wrap=True)
    table.add_row("Зарплатная карта", "•••• 4321", "84 250,17 ₽")
    table.add_row("Кредитная карта", "•••• 8765", "120 000,00 ₽")
    table.add_row("Накопительный счёт", "•••• 1199", "512 300,00 ₽")
    table.add_section()
    table.add_row("Итого доступно", "", "716 550,17 ₽")
    c.print(table)

    c.print(f"\nНа картах и счетах сейчас доступно [bold {GREEN}]716 550,17 ₽[/].")


def render(name: str, fn, *, width: int = 74, title: str) -> Path:
    console = Console(record=True, width=width, file=io.StringIO())
    fn(console)
    path = OUT / f"{name}.svg"
    console.save_svg(str(path), title=title, theme=DIMMED_MONOKAI)
    return path


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn, title in (
        ("banner", _banner, "sber-mcp"),
        ("login", _login, "sber-unofficial-mcp login"),
        ("status", _status, "sber-unofficial-mcp status"),
        ("claude-chat", _chat, "claude — sber MCP"),
    ):
        p = render(name, fn, title=title)
        print("wrote", p.relative_to(OUT.parents[2]))


if __name__ == "__main__":
    main()
