"""Guards for the generated README graphics and localized READMEs.

The point of tools/render_brand.py is that the version, the tool count and the
tool list in the docs cannot drift from the code. These tests are what makes
that promise real: they fail when the committed output no longer matches what
the generator produces, when a new MCP tool has no group, or when one language
falls out of step with the others.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# The sdist ships the tests but not the MCP server source or docs/brand — this
# suite only means anything in a full checkout.
if not (ROOT / "mcp" / "sber_unofficial_mcp" / "server.py").exists() \
        or not (ROOT / "docs" / "brand" / "content.toml").exists():
    pytest.skip("brand generation needs a full repo checkout", allow_module_level=True)

sys.path.insert(0, str(ROOT / "tools"))

import render_brand as rb  # noqa: E402  - needs the sys.path line above


@pytest.fixture(scope="module")
def built() -> dict[str, str]:
    files, _ = rb.build()
    return files


def test_committed_output_is_current(built: dict[str, str]) -> None:
    """The tree matches the generator. Run `python tools/render_brand.py`."""
    stale = []
    for rel, expected in built.items():
        path = ROOT / rel
        if not path.exists():
            stale.append(f"{rel} (missing)")
        elif path.read_text(encoding="utf-8") != expected:
            stale.append(rel)
    assert not stale, "out of date, re-run tools/render_brand.py: " + ", ".join(stale)


def test_no_orphaned_assets(built: dict[str, str]) -> None:
    """Nothing lingers in docs/img that the generator would not produce."""
    on_disk = {p.relative_to(ROOT).as_posix()
               for p in ROOT.joinpath("docs", "img").rglob("*.svg")}
    assert on_disk - built.keys() == set()


def test_build_is_deterministic() -> None:
    """Same inputs, byte-identical outputs — otherwise CI would commit forever."""
    first, _ = rb.build()
    second, _ = rb.build()
    assert first == second


def test_every_tool_has_a_group() -> None:
    """A tool added to the server must land in a documented group.

    rb.grouped() raises on an unmatched tool; this pins that the real server
    is fully covered right now, so the failure lands on the person adding the
    tool rather than on a silently thinner diagram.
    """
    names = rb.tools()
    assert len(names) == sum(len(items) for _, items in rb.grouped(names))
    assert rb.GATED in names, "the money-moving tool must still exist and be flagged"


def test_unknown_tool_prefix_is_rejected() -> None:
    with pytest.raises(SystemExit, match="matches no group"):
        rb.grouped(["sber_products", "sber_brand_new_thing"])


def test_every_group_is_labelled_in_every_language() -> None:
    """A group added to TOOL_GROUPS needs a label before it can be drawn.

    Without this the render dies with a bare KeyError in whichever language was
    forgotten — and only once a tool actually lands in the new group.
    """
    import tomllib

    content = tomllib.loads((ROOT / "docs" / "brand" / "content.toml").read_text(encoding="utf-8"))
    wanted = {key for key, _ in rb.TOOL_GROUPS}
    for lang in rb.LANGS:
        missing = wanted - content[lang]["tool_groups"].keys()
        assert not missing, f"{lang}.tool_groups has no label for: {sorted(missing)}"


def test_a_growing_group_still_fits_its_panel() -> None:
    """The tools diagram must grow with the tool list, not clip it.

    Panel height used to be a constant, so the 6th tool in a group was drawn
    past the panel edge and outside the viewBox — the graphic quietly showed
    5 of 6. Render a deliberately oversized group and check the last baseline
    is inside both.
    """
    import tomllib

    content = tomllib.loads((ROOT / "docs" / "brand" / "content.toml").read_text(encoding="utf-8"))
    big = [f"sber_transfer_x{i}" for i in range(9)]
    ctx = {"version": "9.9.9", "tools": big, "tool_count": len(big),
           "groups": [("mutations", big)]}
    svg = rb.tools_svg(content["ru"], ctx)

    root = ET.fromstring(svg)
    height = float(root.get("height"))
    baselines = [float(el.get("y")) for el in root.iter("{http://www.w3.org/2000/svg}text")]
    assert max(baselines) < height, "a tool name is drawn outside the viewBox"

    # the group panel is the 539-wide card, not the full-bleed background
    panel = next(el for el in root.iter("{http://www.w3.org/2000/svg}rect")
                 if el.get("width") == "539")
    panel_bottom = float(panel.get("y")) + float(panel.get("height"))
    assert max(baselines) < panel_bottom, "a tool name is drawn below its panel"


def test_charts_degrade_instead_of_crashing(monkeypatch, tmp_path: Path) -> None:
    """Bad or half-written docs/data must mean "no chart", never a failed run.

    These files come from a scheduled API fetch; a rate-limited or truncated
    response must not take the whole render down on main.
    """
    import tomllib

    content = tomllib.loads((ROOT / "docs" / "brand" / "content.toml").read_text(encoding="utf-8"))
    ctx = {"version": "9.9.9", "tools": rb.tools(), "tool_count": 14, "groups": []}
    monkeypatch.setattr(rb, "DATA", tmp_path)

    for junk in ('{"not": "a list"}', "[]", "not json at all",
                 '[{"contributions": 1}]', '["alice", "bob"]',
                 '[{"login": "", "contributions": 1}]'):
        (tmp_path / "contributors.json").write_text(junk, encoding="utf-8")
        assert rb.contributors(content["ru"], ctx) is None, f"should have declined: {junk}"

    for junk in ('[{"stars": "lots"}, {"stars": 2}]', '[{"stars": 1}]', "[]"):
        (tmp_path / "stars.json").write_text(junk, encoding="utf-8")
        assert rb.star_history(content["ru"], ctx) is None, f"should have declined: {junk}"


def test_graphics_carry_no_untranslated_english() -> None:
    """Every visible string in a graphic comes from that language's block.

    A literal baked into the renderer would show English in the Russian and
    Chinese images — the exact bug these per-language renders exist to avoid.
    """
    files, _ = rb.build()
    for lang, word in (("ru", "password"), ("zh", "password"),
                       ("ru", " commits"), ("zh", " commits")):
        svg = files.get(f"docs/img/{lang}/flow.svg", "") + files.get(f"docs/img/{lang}/contributors.svg", "")
        assert word not in svg, f"{lang}: untranslated English {word!r} in a graphic"


def test_facts_match_the_source() -> None:
    """Version and tool list come from the code, not from a hand-typed literal."""
    pkg = (ROOT / "mcp" / "sber_unofficial_mcp" / "__init__.py").read_text(encoding="utf-8")
    assert rb.version() == re.search(r'__version__\s*=\s*"([^"]+)"', pkg).group(1)

    server = (ROOT / "mcp" / "sber_unofficial_mcp" / "server.py").read_text(encoding="utf-8")
    for name in rb.tools():
        assert f"async def {name}(" in server


def test_readme_states_the_real_tool_count(built: dict[str, str]) -> None:
    count = str(len(rb.tools()))
    for lang in rb.LANGS:
        readme = built[rb.README_NAME[lang]]
        assert count in readme, f"{lang}: README never mentions the {count} tools"


def test_svg_is_well_formed(built: dict[str, str]) -> None:
    """GitHub serves these through camo; a malformed one just fails to draw."""
    for rel, svg in sorted(built.items()):
        if not rel.endswith(".svg"):
            continue
        try:
            ET.fromstring(svg)
        except ET.ParseError as exc:
            pytest.fail(f"{rel}: malformed SVG — {exc}")



def test_languages_are_structurally_identical() -> None:
    """Every language defines the same keys, arrays of the same shape.

    The renderer indexes these positionally, so a translation that drops a row
    or turns a bool into a string would raise at render time in that language
    only — which is exactly the bug nobody notices until a reader reports it.
    """
    import tomllib

    content = tomllib.loads((ROOT / "docs" / "brand" / "content.toml").read_text(encoding="utf-8"))
    ref = content["ru"]
    for lang in rb.LANGS:
        block = content[lang]
        assert block.keys() == ref.keys(), f"{lang}: key set differs from ru"
        assert block["tool_groups"].keys() == ref["tool_groups"].keys(), f"{lang}: groups differ"
        for key, value in ref.items():
            other = block[key]
            assert type(other) is type(value), f"{lang}.{key}: type differs from ru"
            if isinstance(value, list):
                assert len(other) == len(value), f"{lang}.{key}: row count differs from ru"
                for i, (a, b) in enumerate(zip(value, other, strict=True)):
                    if isinstance(a, list):
                        assert [type(x) for x in a] == [type(x) for x in b], \
                            f"{lang}.{key}[{i}]: column types differ from ru"
            if isinstance(value, str) and "{n}" in value:
                assert "{n}" in other, f"{lang}.{key}: lost the {{n}} tool-count placeholder"


def test_templates_use_the_same_placeholders() -> None:
    """A placeholder typo in one language is a hard build failure; catch it here
    with a message that names the language rather than the regex."""
    seen = {}
    for lang in rb.LANGS:
        text = (ROOT / "docs" / "brand" / f"readme.{lang}.md").read_text(encoding="utf-8")
        seen[lang] = sorted(set(rb.PLACEHOLDER.findall(text)))
    assert len(set(map(tuple, seen.values()))) == 1, f"placeholder sets differ: {seen}"


def test_no_real_looking_secrets_in_brand_content() -> None:
    """The graphics ship synthetic data only — this is a public repo."""
    text = (ROOT / "docs" / "brand" / "content.toml").read_text(encoding="utf-8")
    for phone in re.findall(r"\+7[\d\s\-()]{10,}", text):
        assert phone.strip() == "+7 900 000-00-11", f"non-synthetic phone: {phone!r}"
    assert "UFS-" not in text
