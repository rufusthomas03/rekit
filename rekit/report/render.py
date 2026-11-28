"""Render a :class:`Report` as Markdown, self-contained HTML, or JSON."""
from __future__ import annotations

import html
import json
from dataclasses import asdict, dataclass, field
from typing import List, Optional, Sequence


@dataclass
class Section:
    title: str
    columns: List[str]
    rows: List[Sequence] = field(default_factory=list)
    note: str = ""
    truncated: int = 0          # rows left out because of a limit
    preformatted: Optional[str] = None   # e.g. a process tree


@dataclass
class Report:
    title: str
    summary: List[str] = field(default_factory=list)       # "key: value" lines
    sections: List[Section] = field(default_factory=list)

    def add(self, section: Section, limit: Optional[int] = None) -> Section:
        if limit is not None and len(section.rows) > limit:
            section.truncated = len(section.rows) - limit
            section.rows = section.rows[:limit]
        self.sections.append(section)
        return section


def _md_cell(v) -> str:
    s = "" if v is None else str(v)
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(r: Report) -> str:
    out = ["# " + r.title, ""]
    out += ["- " + s for s in r.summary]
    for s in r.sections:
        out += ["", "## " + s.title, ""]
        if s.note:
            out += [s.note, ""]
        if s.preformatted is not None:
            out += ["```", s.preformatted.rstrip("\n"), "```"]
            continue
        if not s.rows:
            out.append("_none_")
            continue
        out.append("| " + " | ".join(s.columns) + " |")
        out.append("|" + "---|" * len(s.columns))
        for row in s.rows:
            out.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        if s.truncated:
            out += ["", "_... %d more rows not shown (raise the limit to see them)_" % s.truncated]
    return "\n".join(out) + "\n"


_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:1200px;
padding:0 1rem;color:#1d1d1f;background:#fff}
h1{font-size:1.6rem;margin-bottom:.3rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.3rem}
ul.summary{background:#f6f7f9;border-radius:8px;padding:.8rem 1.6rem;list-style:none}
ul.summary li{padding:.1rem 0}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{border:1px solid #e1e3e8;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-all}
th{background:#f0f2f5;position:sticky;top:0}
tr:nth-child(even) td{background:#fafbfc}
pre{background:#f6f7f9;padding:.8rem;border-radius:8px;overflow-x:auto;font-size:12.5px}
.note{color:#555}.more{color:#888;font-style:italic}
nav{font-size:13px;margin:1rem 0}nav a{margin-right:.8rem;color:#2458b3;text-decoration:none}
@media (prefers-color-scheme:dark){body{background:#16171a;color:#e6e6e6}th{background:#24262b}
td{border-color:#33363c}th{border-color:#33363c}tr:nth-child(even) td{background:#1c1e22}
ul.summary,pre{background:#1f2125}.note{color:#aaa}nav a{color:#7fa8ff}}
"""


def to_html(r: Report) -> str:
    e = html.escape
    parts = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             "<title>%s</title><style>%s</style></head><body>" % (e(r.title), _CSS),
             "<h1>%s</h1>" % e(r.title)]
    if r.summary:
        parts.append("<ul class='summary'>" + "".join("<li>%s</li>" % e(s) for s in r.summary) + "</ul>")
    parts.append("<nav>" + "".join("<a href='#s%d'>%s</a>" % (i, e(s.title)) for i, s in enumerate(r.sections)) + "</nav>")
    for i, s in enumerate(r.sections):
        parts.append("<h2 id='s%d'>%s</h2>" % (i, e(s.title)))
        if s.note:
            parts.append("<p class='note'>%s</p>" % e(s.note))
        if s.preformatted is not None:
            parts.append("<pre>%s</pre>" % e(s.preformatted))
            continue
        if not s.rows:
            parts.append("<p class='more'>none</p>")
            continue
        parts.append("<table><thead><tr>%s</tr></thead><tbody>" % "".join("<th>%s</th>" % e(c) for c in s.columns))
        for row in s.rows:
            parts.append("<tr>%s</tr>" % "".join("<td>%s</td>" % e("" if c is None else str(c)) for c in row))
        parts.append("</tbody></table>")
        if s.truncated:
            parts.append("<p class='more'>... %d more rows not shown</p>" % s.truncated)
    parts.append("</body></html>")
    return "\n".join(parts)


def to_json(r: Report) -> str:
    return json.dumps(asdict(r), indent=2, default=str)


def render(r: Report, fmt: str) -> str:
    fmt = fmt.lower()
    if fmt in ("md", "markdown"):
        return to_markdown(r)
    if fmt == "html":
        return to_html(r)
    if fmt == "json":
        return to_json(r)
    raise ValueError("unknown format %r (use md, html or json)" % fmt)
