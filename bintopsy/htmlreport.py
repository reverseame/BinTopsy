# -*- coding: utf-8 -*-
"""
Self-contained HTML report for `bintopsy report` / `bintopsy memory`.

Everything the pipeline computed is already in memory (dissector document,
call trace, IoCs, behaviour findings, technique hits, artifact list), so the
page is rendered from those objects rather than re-read from disk. No
external assets; a few lines of inline JS for table sorting.
"""

import hashlib
import html
import os

from .behavior import TACTIC_OF, TACTIC_ORDER

_ = html.escape

CSS = """
 body { font-family: -apple-system, Segoe UI, sans-serif; margin: 2rem auto; max-width: 1200px; color: #222; }
 h1 { font-size: 1.6rem; margin-bottom: .2rem; } h2 { font-size: 1.2rem; margin-top: 2rem; border-bottom: 1px solid #ddd; }
 table { border-collapse: collapse; width: 100%; margin-top: .6rem; font-size: .92rem; }
 th, td { padding: 5px 9px; border-bottom: 1px solid #e5e5e5; text-align: left; vertical-align: top; }
 th { background: #f3f3f8; cursor: pointer; user-select: none; } th.sorted::after { content: " ▾"; }
 tr:hover { background: #fffbe6; } code, .mono { font-family: ui-monospace, Menlo, monospace; font-size: .88em; }
 .meta { color: #666; font-size: .9rem; } .kv td:first-child { color: #666; width: 11rem; }
 .tag { display: inline-block; padding: 1px 6px; border-radius: 3px; background: #eef; font-size: .8em; margin-right: 3px; }
 .tag.dyn { background: #d4f5dd; color: #1b5e20; }
 .ev { color: #555; font-size: .85em; } .warn { background: #fde8e8; } .mid { background: #fff3cd; }
 .strip { display: grid; grid-template-columns: repeat(11, 1fr); gap: 4px; margin-top: .6rem; }
 .tactic { background: #f7f7fa; border: 1px solid #e1e1ea; border-radius: 4px; padding: 4px; min-height: 3rem; font-size: .75rem; }
 .tactic b { display: block; font-size: .7rem; color: #555; margin-bottom: 3px; }
 .tech { display: block; margin: 2px 0; padding: 2px 4px; border-radius: 3px; background: #ffe766; }
 .tech.hot { background: #ff6666; color: #fff; }
 .empty { color: #999; }
"""

JS = """
document.querySelectorAll('table.sortable th').forEach((th, i) => th.addEventListener('click', () => {
  const tb = th.closest('table').tBodies[0], rows = [...tb.rows];
  const num = rows.every(r => !isNaN(parseFloat(r.cells[i].dataset.v ?? r.cells[i].textContent)));
  const dir = th.classList.toggle('sorted') ? 1 : -1;
  th.parentNode.querySelectorAll('th').forEach(o => o !== th && o.classList.remove('sorted'));
  rows.sort((a, b) => { const x = a.cells[i].dataset.v ?? a.cells[i].textContent, y = b.cells[i].dataset.v ?? b.cells[i].textContent;
    return dir * (num ? parseFloat(x) - parseFloat(y) : x.localeCompare(y)); });
  rows.forEach(r => tb.appendChild(r));
}));
"""


def file_hashes(data, r2=None):
    """MD5/SHA1/SHA256 (+ TLSH, + imphash when the import table is readable)."""
    out = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    try:
        import tlsh
        out["tlsh"] = tlsh.hash(data) if len(data) >= 50 else "n/a"
    except ImportError:
        pass
    if r2 is not None:
        imports = r2.cmdj("iij") or []
        entries = []
        for imp in imports:
            lib = (imp.get("libname") or imp.get("lib") or "").lower()
            name = (imp.get("name") or "").lower()
            if not lib or not name:
                continue
            lib = lib.rsplit(".", 1)[0] if lib.endswith((".dll", ".ocx", ".sys")) else lib
            entries.append(f"{lib}.{name}")
        if entries:
            out["imphash"] = hashlib.md5(",".join(entries).encode()).hexdigest()
    return out


def binary_info(r2):
    info = (r2.cmdj("iIj") or {}) if r2 is not None else {}
    keys = ("bintype", "arch", "bits", "os", "compiler", "class", "subsys", "baddr",
            "canary", "nx", "pic", "stripped", "static", "signed", "relocs")
    out = {}
    for k in keys:
        if k in info:
            v = info[k]
            out[k] = hex(v) if k == "baddr" and isinstance(v, int) else v
    return out


def _kv_table(rows):
    return "<table class='kv'>" + "".join(
        f"<tr><td>{_(str(k))}</td><td class='mono'>{_(str(v))}</td></tr>" for k, v in rows) + "</table>"


def _attack_strip(hits):
    cells = []
    max_score = max((len(h["functions"]) for h in hits.values()), default=1)
    for tactic in TACTIC_ORDER:
        techs = sorted(t for t in hits if TACTIC_OF.get(t) == tactic)
        inner = "".join(
            f"<a class='tech{' hot' if len(hits[t]['functions']) >= max(2, max_score) else ''}' "
            f"href='https://attack.mitre.org/techniques/{t.replace('.', '/')}/' target='_blank' "
            f"title='{_(hits[t]['name'])}'>{t} ×{len(hits[t]['functions'])}</a>"
            for t in techs) or "<span class='empty'>—</span>"
        cells.append(f"<div class='tactic'><b>{_(tactic)}</b>{inner}</div>")
    return "<div class='strip'>" + "".join(cells) + "</div>"


def _is_dynamic(hit):
    return any(e.endswith("dyn)") for _, ev in hit["functions"] for e in ev)


def _techniques_table(hits):
    if not hits:
        return "<p class='empty'>No technique had API/string evidence.</p>"
    rows = []
    for tid, h in sorted(hits.items(), key=lambda kv: (-len(kv[1]["functions"]), kv[0])):
        ev = "<br>".join(f"<code>{_(fn)}</code> <span class='ev'>{_(', '.join(e))}</span>"
                         for fn, e in h["functions"][:8])
        if len(h["functions"]) > 8:
            ev += f"<br><span class='ev'>… {len(h['functions']) - 8} more</span>"
        dyn = "<span class='tag dyn'>emulated</span>" if _is_dynamic(h) else ""
        rows.append(f"<tr><td><a href='https://attack.mitre.org/techniques/{tid.replace('.', '/')}/' "
                    f"target='_blank'>{tid}</a> {dyn}</td><td>{_(h['name'])}</td>"
                    f"<td>{_(TACTIC_OF.get(tid, ''))}</td><td data-v='{len(h['functions'])}'>{len(h['functions'])}</td>"
                    f"<td>{ev}</td></tr>")
    return ("<table class='sortable'><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th>"
            "<th>Functions</th><th>Evidence</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _functions_table(findings, dissected, gallery_by_name):
    """Behaviour matrix merged with structure (CC, size, entropy) and CFG links."""
    struct = {f["name"]: f for f in dissected.get("functions", [])}
    rows = []
    for f in findings:
        name = f["function"]
        d = struct.get(name, {})
        s = d.get("structure") or {}
        buckets = " ".join(f"<span class='tag'>{_(b)} {n}</span>" for b, n in sorted(f["buckets"].items()))
        techs = "<br>".join(f"<b>{_(t['id'])}</b> <span class='ev'>{_(', '.join(t['evidence']))}</span>"
                            for t in f.get("techniques", []))
        cls = "warn" if any(t["id"].startswith(("T1055", "T1486", "T1003")) for t in f.get("techniques", [])) \
            else ("mid" if f.get("techniques") else "")
        pdf = gallery_by_name.get(name)
        link = f" <a href='graphs/{_(pdf)}' target='_blank'>CFG</a>" if pdf else ""
        rows.append(f"<tr class='{cls}'><td><code>{_(name)}</code>{link}</td>"
                    f"<td data-v='{f.get('cc', 0)}'>{f.get('cc', 0)}</td>"
                    f"<td data-v='{d.get('size', 0)}'>{d.get('size', '')}</td>"
                    f"<td data-v='{d.get('entropy', 0)}'>{d.get('entropy', '')}</td>"
                    f"<td data-v='{len(s.get('callees') or ())}'>{len(s.get('callees') or ())}</td>"
                    f"<td>{buckets}</td><td>{techs}</td></tr>")
    if not rows:
        return "<p class='empty'>No function with interesting API usage.</p>"
    return ("<table class='sortable'><thead><tr><th>Function</th><th>CC</th><th>Size</th><th>Entropy</th>"
            "<th>Callees</th><th>Capabilities</th><th>ATT&amp;CK</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _top_functions(dissected, gallery_by_name, n=15):
    funcs = sorted(dissected.get("functions", []),
                   key=lambda f: (-(f.get("structure") or {}).get("cc", 0), -f.get("size", 0)))[:n]
    if not funcs:
        return ""
    rows = []
    for f in funcs:
        s = f.get("structure") or {}
        pdf = gallery_by_name.get(f["name"])
        link = f" <a href='graphs/{_(pdf)}' target='_blank'>CFG</a>" if pdf else ""
        rows.append(f"<tr><td><code>{_(f['name'])}</code>{link}</td><td>{_(f.get('address_hex', ''))}</td>"
                    f"<td data-v='{s.get('cc', 0)}'>{s.get('cc', 0)}</td><td data-v='{s.get('nbbs', 0)}'>{s.get('nbbs', 0)}</td>"
                    f"<td data-v='{f.get('size', 0)}'>{f.get('size', 0)}</td><td data-v='{f.get('entropy', 0)}'>{f.get('entropy', '')}</td>"
                    f"<td class='ev'>{_(', '.join((s.get('callees') or [])[:6]))}</td></tr>")
    return ("<table class='sortable'><thead><tr><th>Function</th><th>Address</th><th>CC</th><th>Blocks</th>"
            "<th>Size</th><th>Entropy</th><th>Callees</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _iocs_section(iocs):
    if not iocs:
        return "<p class='empty'>No IoC strings found.</p>"
    by_cat = {}
    for e in iocs:
        by_cat.setdefault(e["category"], []).append(e)
    parts = []
    for cat, entries in sorted(by_cat.items()):
        rows = []
        for e in entries:
            tags = [s for s in e["sources"] if s not in ("ascii", "utf16")]
            if e.get("attrs", {}).get("private"):
                tags.append("private")
            fns = ", ".join(e.get("functions", [])[:3])
            rows.append(f"<tr><td class='mono'>{_(e['value'])}</td>"
                        f"<td>{' '.join(f'<span class=tag>{_(t)}</span>' for t in tags)}</td>"
                        f"<td class='ev'>{_(fns)}</td></tr>")
        parts.append(f"<h3>{_(cat)} <span class='meta'>({len(entries)})</span></h3>"
                     "<table><thead><tr><th>Value</th><th>Source</th><th>Referenced by</th></tr></thead>"
                     f"<tbody>{''.join(rows)}</tbody></table>")
    return "".join(parts)


def _artifacts_table(out_dir, artifacts):
    rows = []
    for label, path, desc in artifacts:
        if path is None:
            rows.append(f"<tr><td>{_(label)}</td><td class='empty'>(skipped)</td><td>{_(desc)}</td></tr>")
            continue
        rel = os.path.relpath(path, out_dir)
        if os.path.isdir(path) and os.path.exists(os.path.join(path, "index.html")):
            rel = os.path.join(rel, "index.html")
        rows.append(f"<tr><td>{_(label)}</td><td><a href='{_(rel)}' target='_blank'>{_(rel)}</a></td>"
                    f"<td>{_(desc)}</td></tr>")
    return ("<table><thead><tr><th>Step</th><th>Artifact</th><th>What it shows</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def render(*, sample, out_dir, data, r2, dissected, calls, iocs, findings, hits, artifacts,
           gallery=(), extra_info=()):
    """Full HTML page as a string."""
    hashes = file_hashes(data, r2)
    info = binary_info(r2)
    gallery_by_name = {g["name"]: g["pdf"] for g in gallery}
    funcs = dissected.get("functions", [])
    entropies = [f.get("entropy", 0) for f in funcs]
    summary = [
        ("File", sample), ("Size", f"{len(data)} bytes"),
        *hashes.items(),
        *((k, v) for k, v in info.items()),
        *extra_info,
        ("Functions", f"{len(funcs)} ({len(calls.get('functions', []))} with calls)"),
        ("Function entropy", f"max {max(entropies):.2f}, mean {sum(entropies) / len(entropies):.2f}"
         if entropies else "n/a"),
        ("IoCs", f"{len(iocs)}"),
        ("ATT&CK techniques", f"{len(hits)} with evidence"
         + (f", {sum(1 for h in hits.values() if _is_dynamic(h))} confirmed by emulation"
            if any(_is_dynamic(h) for h in hits.values()) else "")),
    ]
    verdict_bits = []
    if any(t.startswith("T1055") for t in hits):
        verdict_bits.append("process injection")
    if "T1486" in hits:
        verdict_bits.append("ransomware-like")
    if "T1490" in hits:
        verdict_bits.append("inhibits recovery")
    if any(t.startswith("T1071") or t == "T1105" for t in hits):
        verdict_bits.append("network C2 / download")
    if any(TACTIC_OF.get(t) == "Persistence" for t in hits):
        verdict_bits.append("persistence")
    verdict = ", ".join(verdict_bits) if verdict_bits else "no high-confidence malicious capability from static evidence"

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>BinTopsy report — {_(sample)}</title>
<style>{CSS}</style></head>
<body>
<h1>BinTopsy report — {_(sample)}</h1>
<p class="meta">Static triage. Every ATT&amp;CK technique below is backed by API/string evidence inside one function;
scores are counts of such functions. Summary: <b>{_(verdict)}</b>.</p>

<h2>Sample</h2>
{_kv_table(summary)}

<h2>ATT&amp;CK coverage</h2>
{_attack_strip(hits)}
{_techniques_table(hits)}

<h2>Functions with interesting behaviour</h2>
<p class="meta">Capability buckets count API calls; weak APIs (memcpy, Sleep, stat, …) never make a function interesting on their own.</p>
{_functions_table(findings, dissected, gallery_by_name)}

<h2>Indicators of compromise</h2>
{_iocs_section(iocs)}

<h2>Most complex functions</h2>
{_top_functions(dissected, gallery_by_name)}

<h2>Artifacts</h2>
{_artifacts_table(out_dir, artifacts)}
<script>{JS}</script>
</body></html>
"""
