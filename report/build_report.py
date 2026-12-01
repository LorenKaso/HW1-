#!/usr/bin/env python3
"""Build the final submission report (assignment §10/§11).

    python report/build_report.py            # HTML + PDF
    python report/build_report.py --html     # HTML only

Inputs : report/src/*.md (report text, in file-name order) plus the phase folders.
Outputs: report/Final_Report.html, report/Final_Report.pdf

Standard library only, plus pypdf (page numbers) and a local Chrome or Edge (HTML -> PDF).
The findings tables are generated from the phase CSV files, and source excerpts are read with
`git show <pinned commit>:<path>`, so the report cannot drift from the phase data.

Markdown subset: headings (optional {#id}), paragraphs, lists (nested by indent), GFM tables,
fenced code, blockquotes, hr, **bold**, *italic*, `code`, [links](..), ![img](..), and a small
whitelist of inline HTML tags. Lines starting with @@ are build directives (see `directive()`).
"""
import csv
import html
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "report"
SRC_DIR = OUT_DIR / "src"
COMMIT = "edc39c229c67cfe2198bed98a229a3719aeb01b2"
HTML_OUT = OUT_DIR / "Final_Report.html"
PDF_OUT = OUT_DIR / "Final_Report.pdf"
FOOTER_LABEL = "EspoCRM 9.0.0 - LLM-assisted detection and verification of injection and XSS"

csv.field_size_limit(10**7)
TOC = []  # (level, id, text)
_ids = set()


# ----------------------------------------------------------------------------- inline markdown
INLINE_HTML = re.compile(
    r"</?(?:span|br|sup|sub|b|i|u|small|mark|kbd|a|em|strong)(?:\s[^<>]*)?/?>")
CODE_SPAN = re.compile(r"``(.+?)``|`([^`\n]+)`")


def rel(p):
    """Path of a repo file as seen from the report folder (for <img src>, <a href>)."""
    return os.path.relpath(ROOT / p, OUT_DIR).replace(os.sep, "/")


def _fmt(s, allow_html):
    keep = []

    def autolink(m):
        keep.append('<a href="%s">%s</a>' % (m.group(1), html.escape(m.group(1), quote=False)))
        return "\x00%d\x00" % (len(keep) - 1)
    s = re.sub(r"<(https?://[^>\s]+)>", autolink, s)
    if allow_html:
        def k(m):
            keep.append(m.group(0))
            return "\x00%d\x00" % (len(keep) - 1)
        s = INLINE_HTML.sub(k, s)
    s = html.escape(s, quote=False)
    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)",
               lambda m: '<img alt="%s" src="%s">' % (m.group(1), _href(m.group(2))), s)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)",
               lambda m: '<a href="%s">%s</a>' % (_href(m.group(2)), m.group(1)), s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*\\])\*(?![\s*])(.+?)(?<![\s\\])\*(?![\w*])", r"<em>\1</em>", s)
    s = s.replace("\\*", "*")
    return re.sub(r"\x00(\d+)\x00", lambda m: keep[int(m.group(1))], s)


def _href(target):
    if re.match(r"^(https?:|mailto:|#)", target):
        return target
    if target.startswith("repo:"):
        return rel(target[5:])
    return target


def inline(t, allow_html=True):
    codes = []

    def code(m):  # protect code spans, so emphasis may contain them: **`x` y**
        c = m.group(1).strip() if m.group(1) is not None else m.group(2)
        codes.append("<code>%s</code>" % html.escape(c, quote=False))
        return "\x01%d\x01" % (len(codes) - 1)
    s = _fmt(CODE_SPAN.sub(code, t), allow_html)
    return re.sub(r"\x01(\d+)\x01", lambda m: codes[int(m.group(1))], s)


# ----------------------------------------------------------------------------- block markdown
LIST_RE = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
BLOCK_HTML = re.compile(r"^</?(div|table|figure|section|svg|p|h\d|img|ul|ol|pre|blockquote|hr|"
                        r"details|figcaption|thead|tbody|tr|td|th|style)\b")


def slug(text):
    s = re.sub(r"<[^>]+>", "", text)
    s = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "s"
    base, n = s, 2
    while s in _ids:
        s = "%s-%d" % (base, n)
        n += 1
    _ids.add(s)
    return s


def is_block_start(lines, i, allow_html):
    line = lines[i]
    if line.startswith("@@") or re.match(r"^\s*(```|~~~)", line) or re.match(r"^#{1,6}\s", line):
        return True
    if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", line) or line.startswith(">"):
        return True
    if LIST_RE.match(line):
        return True
    if line.lstrip().startswith("|") and i + 1 < len(lines) and \
            re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
        return True
    if allow_html and BLOCK_HTML.match(line.strip()):
        return True
    return False


def split_row(line):
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line)]


def render_list(items, allow_html):
    tag = "ol" if items[0][1] else "ul"
    out, i = ["<%s>" % tag], 0
    while i < len(items):
        ind, j, children = items[i][0], i + 1, []
        while j < len(items) and items[j][0] > ind:
            children.append(items[j])
            j += 1
        li = inline(" ".join(items[i][2]), allow_html)
        if children:
            li += render_list(children, allow_html)
        out.append("<li>%s</li>" % li)
        i = j
    out.append("</%s>" % tag)
    return "".join(out)


def md(text, allow_html=True, shift=0, toc=True):
    lines = text.replace("\r\n", "\n").split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("@@"):
            out.append(directive(line[2:].strip()))
            i += 1
            continue
        m = re.match(r"^(\s*)(`{3,}|~{3,})(.*)$", line)
        if m:
            fence, indent, buf, j = m.group(2), len(m.group(1)), [], i + 1
            while j < len(lines) and not lines[j].strip().startswith(fence):
                ln = lines[j]
                buf.append(ln[indent:] if ln[:indent].strip() == "" else ln)
                j += 1
            out.append('<pre class="code"><code>%s</code></pre>' % html.escape("\n".join(buf)))
            i = j + 1
            continue
        m = re.match(r"^(#{1,6})\s+(.*?)\s*$", line)
        if m:
            level = min(6, len(m.group(1)) + shift)
            txt = m.group(2)
            mid = re.search(r"\s*\{#([\w-]+)\}\s*$", txt)
            hid = mid.group(1) if mid else None
            txt = txt[:mid.start()] if mid else txt
            hid = hid or slug(txt)
            _ids.add(hid)
            if toc and level <= 2:
                TOC.append((level, hid, txt))
            out.append('<h%d id="%s">%s</h%d>' % (level, hid, inline(txt, allow_html), level))
            i += 1
            continue
        if re.match(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$", line):
            out.append("<hr>")
            i += 1
            continue
        if line.lstrip().startswith("|") and i + 1 < len(lines) and \
                re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
            head = split_row(line)
            rows, j = [], i + 2
            while j < len(lines) and lines[j].lstrip().startswith("|"):
                rows.append(split_row(lines[j]))
                j += 1
            t = ["<table><thead><tr>"] + ["<th>%s</th>" % inline(c, allow_html) for c in head]
            t.append("</tr></thead><tbody>")
            for r in rows:
                t.append("<tr>" + "".join("<td>%s</td>" % inline(c, allow_html) for c in r) + "</tr>")
            t.append("</tbody></table>")
            out.append("".join(t))
            i = j
            continue
        if line.startswith(">"):
            buf, j = [], i
            while j < len(lines) and lines[j].startswith(">"):
                buf.append(re.sub(r"^>\s?", "", lines[j]))
                j += 1
            out.append("<blockquote>%s</blockquote>" % md("\n".join(buf), allow_html, shift, False))
            i = j
            continue
        if LIST_RE.match(line):
            items, j = [], i
            while j < len(lines):
                ln = lines[j]
                lm = LIST_RE.match(ln)
                if lm:
                    items.append([len(lm.group(1).expandtabs(4)), lm.group(2)[0].isdigit(),
                                  [lm.group(3)]])
                    j += 1
                    continue
                if not ln.strip():
                    # a blank line ends the list unless another list item follows it
                    k = j + 1
                    while k < len(lines) and not lines[k].strip():
                        k += 1
                    if k < len(lines) and LIST_RE.match(lines[k]):
                        j = k
                        continue
                    break
                s = ln.strip()
                if s.startswith("```") or s.startswith("~~~") or s.startswith("|") or \
                        re.match(r"^#{1,6}\s", ln) or ln.startswith("@@"):
                    break
                items[-1][2].append(s)  # continuation line of the current item
                j += 1
            out.append(render_list(items, allow_html))
            i = j
            continue
        if allow_html and BLOCK_HTML.match(line.strip()):
            buf, j = [], i
            while j < len(lines) and lines[j].strip():
                buf.append(lines[j])
                j += 1
            out.append("\n".join(buf))
            i = j
            continue
        buf, j = [], i
        while j < len(lines) and lines[j].strip() and (j == i or not is_block_start(lines, j, allow_html)):
            buf.append(lines[j])
            j += 1
        p = inline("\n".join(buf), allow_html).replace("  \n", "<br>\n")
        out.append("<p>%s</p>" % p)
        i = j
    return "\n".join(out)


# ----------------------------------------------------------------------------- helpers
def read(p):
    return (ROOT / p).read_text(encoding="utf-8", errors="replace")


def esc(s):
    return html.escape(s, quote=False)


def git_show(path):
    r = subprocess.run(["git", "-C", str(ROOT / "espocrm"), "show", "%s:%s" % (COMMIT, path)],
                       capture_output=True)
    if r.returncode:
        raise SystemExit("git show failed for %s: %s" % (path, r.stderr.decode()))
    return r.stdout.decode("utf-8", errors="replace").split("\n")


def table(head, rows, cls=""):
    t = ['<table class="%s"><thead><tr>' % cls]
    t += ["<th>%s</th>" % h for h in head]
    t.append("</tr></thead><tbody>")
    for r in rows:
        t.append("<tr>" + "".join("<td>%s</td>" % c for c in r) + "</tr>")
    t.append("</tbody></table>")
    return "".join(t)


def args(rest):
    return [a.strip() for a in rest.split("|")]


# ----------------------------------------------------------------------------- directives
def directive(d):
    name, _, rest = d.partition(" ")
    rest = rest.strip()
    if name == "toc":
        return "<!--TOC-->"
    if name == "pagebreak":
        return '<div class="pb"></div>'
    if name == "phase1":
        return phase1_fragment()
    if name == "img":
        a = args(rest)
        width = a[2] if len(a) > 2 and a[2] else "100%"
        cap = inline(a[1]) if len(a) > 1 else ""
        return ('<figure><img src="%s" style="max-width:%s"><figcaption>%s</figcaption></figure>'
                % (rel(a[0]), width, cap))
    if name == "pre":
        a = args(rest)
        text, title = read(a[0]), a[0]
        if len(a) > 1 and a[1].startswith("lines="):
            lo, hi = map(int, a[1][6:].split("-"))
            text = "\n".join(text.split("\n")[lo - 1:hi])
            title = "%s, lines %d-%d" % (a[0], lo, hi)
        return ('<div class="file"><div class="file-h">%s</div><pre class="raw">%s</pre></div>'
                % (esc(title), esc(text.rstrip())))
    if name == "md":
        a = args(rest)
        shift = int(a[1]) if len(a) > 1 else 3
        return ('<div class="file"><div class="file-h">%s (rendered from Markdown, text unedited)</div>'
                '<div class="response">%s</div></div>' % (esc(a[0]), md(read(a[0]), False, shift, False)))
    if name == "git":
        return git_excerpt(rest)
    if name == "csv":
        return csv_table(rest)
    if name == "semgrep-hits":
        return semgrep_hits()
    if name == "semgrep-errors":
        return semgrep_errors()
    if name == "zap-summary":
        return zap_summary()
    if name == "zap-sqli":
        return zap_sqli()
    if name == "spider":
        return spider()
    raise SystemExit("unknown directive @@%s" % name)


def git_excerpt(rest):
    """@@git path | 10-20, 40-55 | title"""
    a = args(rest)
    path, ranges = a[0], a[1]
    src = git_show(path)
    parts = []
    for r in ranges.split(","):
        lo, hi = map(int, r.strip().split("-"))
        hi = min(hi, len(src))
        parts.append("\n".join("%5d | %s" % (n, src[n - 1]) for n in range(lo, hi + 1)))
    body = "\n      | ...\n".join(parts)
    title = "%s @ %s, lines %s" % (path, COMMIT[:7], ranges)
    return ('<div class="file"><div class="file-h">%s</div><pre class="raw">%s</pre></div>'
            % (esc(title), esc(body)))


def csv_table(rest):
    """@@csv path [| sort] | col:Header | col:Header ...  (cell text rendered as inline markdown)"""
    a = args(rest)
    with open(ROOT / a[0], encoding="utf-8-sig", newline="") as f:
        data = list(csv.DictReader(f))
    n_cols = len(data[0])
    for r in data:
        if None in r or len(r) != n_cols:
            raise SystemExit("malformed CSV row in %s: %s" % (a[0], list(r.values())[0]))
    if len(a) > 1 and a[1] == "sort":
        a.pop(1)
        key = a[1].split(":", 1)[0]

        def order(r):  # L1..L12 first, then D1..; numeric within a prefix
            m = re.match(r"([A-Z]+)(\d+)", r[key])
            return ({"L": 0, "S": 1, "D": 2}.get(m.group(1), 3), int(m.group(2))) if m else (9, 0)
        data.sort(key=order)
    cols = [c.split(":", 1) for c in a[1:]]
    for c in cols:
        if c[0] not in data[0]:
            raise SystemExit("column %s not in %s" % (c[0], a[0]))
    rows = [[inline(soft(r[c[0]] or "–")) for c in cols] for r in data]
    return table([esc(c[1]) for c in cols], rows, "data")


def soft(text):
    """Add zero-width break points inside long path-like tokens so narrow table columns can wrap them."""
    return re.sub(r"\S{16,}", lambda m: re.sub(r"([/_.(:\\,;-])", "\\1\u200b", m.group(0)), text)


def semgrep_hits():
    data = json.loads(read("phase3-sast/raw-custom/semgrep-custom.json"))
    res = sorted(data["results"], key=lambda r: (r["check_id"].split(".")[-1], r["path"], r["start"]["line"]))
    out, current = [], None
    for r in res:
        rule = r["check_id"].split(".")[-1]
        if rule != current:
            n = sum(1 for x in res if x["check_id"].split(".")[-1] == rule)
            out.append("\n== %s (%s, %d hits) ==" % (rule, r["extra"].get("severity", ""), n))
            current = rule
        out.append("%s:%d" % (r["path"], r["start"]["line"]))
    return ('<p class="note">All %d results, grouped by rule and sorted by file and line. Generated from '
            '<code>phase3-sast/raw-custom/semgrep-custom.json</code>.</p>' % len(res)
            + '<pre class="raw cols2">%s</pre>' % esc("\n".join(out).strip()))


def semgrep_errors():
    data = json.loads(read("phase3-sast/raw-custom/semgrep-custom.json"))
    res = [r for r in data["results"] if r["extra"].get("severity") == "ERROR"]
    res.sort(key=lambda r: (r["path"], r["start"]["line"]))
    rows = []
    for r in res:
        # Semgrep CE without login reports extra.lines as "requires login", so read the line from git.
        path = re.sub(r"^espocrm/", "", r["path"])
        line = git_show(path)[r["start"]["line"] - 1].strip()[:110]
        rows.append(["<code>%s</code>" % esc(r["check_id"].split(".")[-1]),
                     "<code>%s</code>" % esc(soft("%s:%d" % (path, r["start"]["line"]))),
                     "<code>%s</code>" % esc(line)])
    return table(["Rule", "File:line", "Code at that line (commit edc39c2)"], rows, "data")


def _zap():
    return read("phase4-dast/raw/2026-11-29-ZAP-Report-localhost.html")


IN_SCOPE_ZAP = {"SQL Injection": "In scope (injection) → D1/D2",
                "Vulnerable JS Library": "Component alert (DOMPurify 2.5.6); noted in §6.3 / §8.2 Q10",
                "Buffer Overflow": "Out of scope (long-string probe, not applicable to PHP)"}


def zap_summary():
    s = _zap()
    m = re.search(r'<table class="alerts".*?</table>', s, re.S)
    rows = []
    for tr in re.findall(r"<tr>(.*?)</tr>", m.group(0), re.S)[1:]:
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)).strip()
                 for c in re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)]
        if len(cells) >= 3:
            name = cells[0]
            rows.append([esc(name), esc(cells[1]), esc(cells[2]),
                         esc(IN_SCOPE_ZAP.get(name, "Out of scope (configuration / information "
                                                     "disclosure / authentication)"))])
    return table(["ZAP alert", "Risk", "Instances", "Relevance to this assignment"], rows, "data")


def zap_sqli():
    s = _zap()
    idx = [m.start() for m in re.finditer(r"SQL Injection", s)]
    seg = s[idx[1]:idx[1] + 12000]
    seg = seg[:seg.find("Instances") + 5000] if "Instances" in seg else seg
    rows = []
    for blk in re.findall(r">URL</td>(.*?)(?=>URL</td>|Instances|Solution)", seg, re.S):
        def f(label):
            mm = re.search(r">%s</td>\s*<td[^>]*>(.*?)</td>" % label, ">URL</td>" + blk, re.S)
            return html.unescape(re.sub(r"<[^>]+>", "", mm.group(1))).strip() if mm else ""
        url = f("URL")
        if not url:
            continue
        rows.append(["<code>%s</code>" % esc(url.split("?")[0].replace("http://localhost:8080", "")),
                     "<code>%s</code>" % esc(f("Parameter")), "<code>%s</code>" % esc(f("Attack")),
                     esc(f("Other Info"))])
    return table(["Endpoint", "Parameter", "Attack", "ZAP's reasoning (verbatim)"], rows, "data")


def spider():
    with open(ROOT / "phase4-dast/raw/spider-urls.csv", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    head, body = rows[0], rows[1:]
    lines = ["%-5s %-4s %-14s %s" % (r[0], r[1], r[3] if len(r) > 3 else "", r[2]) for r in body]
    return ('<p class="note">All %d rows of <code>phase4-dast/raw/spider-urls.csv</code> '
            '(columns: %s).</p>' % (len(body), esc(", ".join(head)))
            + '<pre class="raw small">%s</pre>' % esc("\n".join(lines)))


# ----------------------------------------------------------------------------- Phase 1 embed
def phase1_fragment():
    s = read("phase1-recon/Phase1_Section3_EspoCRM.html")
    body = s[s.index("<body>") + 6:s.index("</body>")]
    body = re.sub(r"<h1>.*?</h1>\s*<div class=\"sub\">.*?</div>", "", body, flags=re.S)
    # Statements the final report updates (listed in the note box of §3).
    old_run = re.search(r"<tr><td>Install / run</td>.*?</tr>", body, re.S)
    body = body.replace(old_run.group(0),
                        "<tr><td>Install / run</td><td><code>docker compose -f phase4-dast/compose.yaml -p hw1 up -d"
                        "</code> (MariaDB 10.11 + EspoCRM 9.0.0-apache on 127.0.0.1:8080, plus the MailHog "
                        "outbound-mail sink). <i>Updated for the final report:</i> the GreenMail container "
                        "planned in Phase 1 was not used; see §2.3.</td></tr>")
    body = body.replace("to confirm in the browser",
                        "confirmed in the browser in Phase 5, Appendix E: <code>L7-backbone-decode.txt</code>")
    # The phase-level headings become report h2 entries in the TOC.

    def h2(m):
        txt = re.sub(r"<[^>]+>", "", m.group(2))
        hid = slug(txt)
        TOC.append((2, hid, txt))
        return '<h2 id="%s"%s>%s</h2>' % (hid, m.group(1), m.group(2))
    body = re.sub(r"<h2((?:\s[^>]*)?)>(.*?)</h2>", h2, body)
    return '<div class="phase1">%s</div>' % body


# ----------------------------------------------------------------------------- assembly
CSS = """
@page { size: A4; margin: 15mm 14mm 17mm 14mm; }
:root { --ink:#1a1f2b; --muted:#5b6472; --line:#d6dbe3; --soft:#f3f5f8; --accent:#1f4e8c;
        --sql:#8a4b08; --xss:#8c1f4e; --os:#2f6b3a; --ok:#2f6b3a; --bad:#a3261a; --warn:#8a6a08; }
* { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font-family: "Segoe UI", Arial, sans-serif; color: var(--ink); font-size: 9.6pt; line-height: 1.42; margin: 0; }
h1 { font-size: 18pt; margin: 0 0 3mm; color: var(--accent); break-before: page; padding-bottom: 1.5mm; border-bottom: 2px solid var(--accent); }
h2 { font-size: 13pt; margin: 6mm 0 2.5mm; padding-bottom: 1mm; border-bottom: 1.2px solid var(--line); color: var(--accent); break-after: avoid; }
h3 { font-size: 11pt; margin: 5mm 0 2mm; break-after: avoid; color: #24324a; }
h4 { font-size: 10pt; margin: 4mm 0 1.5mm; break-after: avoid; }
h5, h6 { font-size: 9.6pt; margin: 3mm 0 1mm; break-after: avoid; }
p { margin: 0 0 2.2mm; }
a { color: var(--accent); text-decoration: none; }
code, .mono { font-family: Consolas, "Courier New", monospace; font-size: 8.5pt; }
code { background: var(--soft); padding: 0 2px; border-radius: 2px; word-break: break-word; }
pre { break-inside: auto; }
pre.code, pre.raw { white-space: pre-wrap; word-break: break-all; font-family: Consolas, monospace; font-size: 7.8pt;
  background: var(--soft); border: 1px solid var(--line); padding: 2.5mm 3mm; border-radius: 4px; line-height: 1.32; margin: 1.5mm 0 3mm; }
pre code { background: none; padding: 0; font-size: inherit; }
pre.raw { font-size: 7.2pt; }
#app-a ~ * pre.raw, #app-a ~ .file pre.raw { font-size: 6.8pt; }
pre.raw.small { font-size: 6.4pt; }
pre.raw.cols2 { columns: 2; column-gap: 6mm; font-size: 6.4pt; }
.box { border: 1px solid var(--line); background: var(--soft); border-radius: 4px; padding: 3mm 4mm; margin: 3mm 0; break-inside: avoid; }
.box p:last-child { margin: 0; }
.box.warn { border-color: #e0c56a; background: #fdf8e6; }
.box.key { border-color: #9db4d6; background: #eef3fa; }
table { width: 100%; border-collapse: collapse; margin: 2mm 0 3.5mm; font-size: 8.3pt; }
th, td { border: 1px solid var(--line); padding: 1.2mm 1.7mm; vertical-align: top; text-align: left; overflow-wrap: break-word; }
img, svg { max-width: 100%; }
pre, code, a { overflow-wrap: anywhere; }
th { background: #e8ecf2; font-weight: 600; }
tr { break-inside: avoid; }
thead { display: table-header-group; }
table.dense { font-size: 7pt; } table.dense td, table.dense th { padding: 0.4mm 1.2mm; }
table.data { font-size: 7.8pt; }
ul, ol { margin: 0 0 2.2mm; padding-left: 5.5mm; } li { margin-bottom: 0.9mm; }
.note { font-size: 8.3pt; color: var(--muted); }
.pb { break-before: page; }
figure { margin: 2mm 0 3.5mm; break-inside: avoid; text-align: center; }
figure img { border: 1px solid var(--line); }
figcaption { font-size: 8.3pt; color: var(--muted); margin-top: 1mm; text-align: left; }
blockquote { margin: 2mm 0; padding: 1mm 3mm; border-left: 3px solid var(--line); color: #333; }
hr { border: 0; border-top: 1px solid var(--line); margin: 4mm 0; }
mark { background: #ffe58a; padding: 0 2px; }
.tag { display: inline-block; font-size: 7.4pt; font-weight: 600; padding: 0 4px; border-radius: 3px; color: #fff; white-space: nowrap; }
.t-sql { background: var(--sql); } .t-xss { background: var(--xss); } .t-os { background: var(--os); } .t-tpl { background: #5a3d8c; } .t-dom { background: #a3361a; }
.t-tool { background: #6b7280; } .t-ver { background: var(--accent); }
.c-conf { color: var(--bad); font-weight: 700; } .c-fp { color: #4b5563; font-weight: 600; } .c-unc { color: var(--warn); font-weight: 700; }
.file { margin: 2mm 0 4mm; }
.file-h { font-family: Consolas, monospace; font-size: 7.8pt; font-weight: 700; background: #e8ecf2; border: 1px solid var(--line);
  border-bottom: 0; padding: 1mm 3mm; border-radius: 4px 4px 0 0; }
.file pre.raw, .file .response { margin-top: 0; border-radius: 0 0 4px 4px; }
.response { border: 1px solid var(--line); padding: 2mm 4mm; font-size: 8.4pt; }
.response table { font-size: 7.4pt; }
.response pre.code { font-size: 7.2pt; }
.tiles { display: flex; gap: 3mm; margin: 3mm 0 4mm; }
.tile { flex: 1; border: 1px solid var(--line); border-radius: 5px; padding: 2.5mm 3mm; background: var(--soft); }
.tile .n { font-size: 20pt; font-weight: 700; line-height: 1.1; }
.tile .l { font-size: 8pt; color: var(--muted); }
.tile.conf .n { color: var(--bad); } .tile.fp .n { color: #4b5563; } .tile.unc .n { color: var(--warn); }
.finding { border: 1px solid var(--line); border-radius: 5px; padding: 0 4mm 2mm; margin: 4mm 0; }
.finding > h3 { margin-top: 3mm; }
.cover { height: 255mm; display: flex; flex-direction: column; justify-content: center; }
.cover h1 { break-before: avoid; border: 0; font-size: 25pt; line-height: 1.2; margin-bottom: 4mm; }
.cover .subtitle { font-size: 13pt; color: #24324a; margin-bottom: 10mm; }
.cover table { width: 75%; font-size: 9.5pt; }
.toc ol { list-style: none; padding-left: 0; }
.toc li.l1 { font-weight: 600; margin-top: 1.6mm; }
.toc li.l2 { padding-left: 6mm; font-size: 9pt; }
.phase1 h2:first-of-type { margin-top: 3mm; }
.phase1 .flow { border: 1px solid var(--line); border-radius: 4px; margin: 3.5mm 0; break-inside: avoid; }
.phase1 .flow-h { background: #e8ecf2; padding: 1.6mm 3mm; font-weight: 600; font-size: 10pt; }
.phase1 .flow table { margin: 0; border: 0; }
.phase1 .flow td { border-left: 0; border-right: 0; }
.phase1 .flow td:first-child { width: 31mm; font-weight: 600; color: var(--muted); }
.phase1 pre.ctx { white-space: pre-wrap; font-family: Consolas, monospace; font-size: 7.9pt; background: var(--soft); border: 1px solid var(--line); padding: 3mm; border-radius: 4px; }
"""


def build_html():
    parts = []
    for f in sorted(SRC_DIR.glob("*.md")):
        parts.append(md(f.read_text(encoding="utf-8")))
    body = "\n".join(parts)
    toc = ['<div class="toc"><h2 id="contents">Contents</h2><ol>']
    for level, hid, txt in TOC:
        toc.append('<li class="l%d"><a href="#%s">%s</a></li>' % (level, hid, inline(txt)))
    toc.append("</ol></div>")
    body = body.replace("<!--TOC-->", "".join(toc))
    doc = ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
           "<title>EspoCRM 9.0.0 – LLM-Assisted Detection and Verification of Injection and XSS – Final Report</title>"
           "<style>%s</style></head><body>\n%s\n</body></html>\n" % (CSS, body))
    HTML_OUT.write_text(doc, encoding="utf-8")
    broken = [h for h in re.findall(r'href="#([\w-]+)"', doc) if h not in _ids and h != "contents"]
    if broken:
        print("WARNING: internal links without a target:", sorted(set(broken)))
    for src in re.findall(r'<img[^>]+src="([^"]+)"', doc):
        if not (OUT_DIR / src).exists():
            print("WARNING: missing image", src)
    print("wrote", HTML_OUT.relative_to(ROOT))


def find_browser():
    for p in [os.environ.get("CHROME", ""),
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              shutil.which("chrome") or "", shutil.which("google-chrome") or "",
              shutil.which("chromium") or "", shutil.which("msedge") or ""]:
        if p and os.path.exists(p):
            return p
    raise SystemExit("No Chrome/Edge found; set CHROME=<path to chrome.exe>")


def build_pdf():
    tmp = OUT_DIR / "_print.pdf"
    cmd = [find_browser(), "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
           "--run-all-compositor-stages-before-draw", "--virtual-time-budget=20000",
           "--print-to-pdf=%s" % tmp, HTML_OUT.as_uri()]
    subprocess.run(cmd, check=True, capture_output=True, timeout=300)
    stamp_page_numbers(tmp, PDF_OUT)
    tmp.unlink()
    print("wrote", PDF_OUT.relative_to(ROOT))


def stamp_page_numbers(src, dst):
    from pypdf import PageObject, PdfReader, PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
    reader = PdfReader(str(src))
    writer = PdfWriter()
    n = len(reader.pages)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"),
                             NameObject("/Subtype"): NameObject("/Type1"),
                             NameObject("/BaseFont"): NameObject("/Helvetica"),
                             NameObject("/Encoding"): NameObject("/WinAnsiEncoding")})
    for i, page in enumerate(reader.pages):
        if i > 0:
            w = float(page.mediabox.width)
            label = "Page %d of %d" % (i + 1, n)
            content = ("BT /FS 7.5 Tf 0.36 0.39 0.45 rg 40 22 Td (%s) Tj ET "
                       "BT /FS 7.5 Tf 0.36 0.39 0.45 rg %.1f 22 Td (%s) Tj ET"
                       % (FOOTER_LABEL, w - 40 - len(label) * 3.9, label))
            ov = PageObject.create_blank_page(width=w, height=float(page.mediabox.height))
            ov[NameObject("/Resources")] = DictionaryObject(
                {NameObject("/Font"): DictionaryObject({NameObject("/FS"): font})})
            cs = DecodedStreamObject()
            cs.set_data(content.encode("latin-1"))
            ov[NameObject("/Contents")] = cs
            page.merge_page(ov)
        # merge_page leaves the page content uncompressed; compress it again (about 3.5x smaller file)
        writer.add_page(page).compress_content_streams()
    writer.compress_identical_objects(remove_identicals=True, remove_orphans=True)
    writer.add_metadata({"/Title": "EspoCRM 9.0.0 - LLM-Assisted Detection and Verification of "
                                   "Injection and XSS Vulnerabilities - Final Report"})
    with open(dst, "wb") as f:
        writer.write(f)
    print("pages:", n)


if __name__ == "__main__":
    build_html()
    if "--html" not in sys.argv:
        build_pdf()
