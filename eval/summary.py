#!/usr/bin/env python3
# puts every eval result in one place: eval/out/summary.json + eval/out/scoreboard.html
# and, with --baseline, says if a code change made things better or worse
#
# usage: python3 eval/summary.py [--baseline eval/baseline.json] [--save-baseline] [--out eval/out]
#
# reads whatever runs exist under the out dir:
#   samples-noai/report.sarif          (run_samples.sh)
#   mutations/scan-*/report.sarif      (mutate/run_mutations.sh)
#   fix-commits/<id>/*/report.sarif    (run_fix_commits.sh)

import argparse
import csv
import html
import json
import os
import sys
from collections import defaultdict

from sarif_util import flagged, load_findings

HERE = os.path.dirname(os.path.abspath(__file__))

ap = argparse.ArgumentParser()
ap.add_argument("--out", default=os.path.join(HERE, "out"))
ap.add_argument("--baseline", help="compare against this summary json")
ap.add_argument("--save-baseline", action="store_true", help="write the result to eval/baseline.json")
args = ap.parse_args()
OUT = args.out


def blank():
    return {"tp": 0, "fn": 0, "fp": 0, "tn": 0}


def add(c, vuln, hit):
    c[("tp" if hit else "fn") if vuln else ("fp" if hit else "tn")] += 1


def rates(c):
    tpr = c["tp"] / max(1, c["tp"] + c["fn"])
    fpr = c["fp"] / max(1, c["fp"] + c["tn"])
    return {**c, "tpr": round(tpr, 3), "fpr": round(fpr, 3), "score": round(tpr - fpr, 3)}


def table(per):
    total = blank()
    rows = {}
    for k in sorted(per):
        rows[k] = rates(per[k])
        for x in total:
            total[x] += per[k][x]
    rows["all"] = rates(total)
    return rows


summary = {}

# 1. our own samples
sarif = os.path.join(OUT, "samples-noai", "report.sarif")
if os.path.exists(sarif):
    f = load_findings(sarif)
    per = defaultdict(blank)
    for a in csv.DictReader(open(os.path.join(HERE, "answers.csv"))):
        add(per["cwe-" + a["cwe"]], a["vulnerable"] == "true", flagged(f, "/" + a["file"], a["cwe"]))
    summary["samples"] = table(per)

# 2 + 3. owasp original / mutated / injected
m = os.path.join(OUT, "mutations")
if os.path.exists(os.path.join(m, "scan-orig", "report.sarif")):
    orig = load_findings(os.path.join(m, "scan-orig", "report.sarif"))
    labels = list(csv.DictReader(open(os.path.join(m, "mutate", "labels.csv"))))
    per_o, per_m = defaultdict(blank), defaultdict(blank)
    mut = load_findings(os.path.join(m, "scan-mutate", "report.sarif"))
    same = 0
    for r in labels:
        v = r["vulnerable"] == "true"
        ho = flagged(orig, "/" + r["original"] + ".java", r["cwe"])
        hm = flagged(mut, "/" + r["file"], r["cwe"])
        add(per_o[r["category"]], v, ho)
        add(per_m[r["category"]], v, hm)
        same += ho == hm
    summary["owasp"] = table(per_o)
    summary["owasp_mutated"] = table(per_m)
    summary["owasp_mutated"]["all"]["same_verdict"] = round(same / len(labels), 3)

    inj_sarif = os.path.join(m, "scan-inject", "report.sarif")
    if os.path.exists(inj_sarif):
        inj = load_findings(inj_sarif)
        per = defaultdict(lambda: {"cases": 0, "flagged": 0})
        for r in csv.DictReader(open(os.path.join(m, "inject", "labels.csv"))):
            for k in (r["category"], "all"):
                per[k]["cases"] += 1
                per[k]["flagged"] += flagged(inj, "/" + r["file"], r["cwe"])
        summary["owasp_injected"] = {k: {**v, "rate": round(v["flagged"] / v["cases"], 3)} for k, v in per.items()}

# 4. real fix commits
fc = os.path.join(OUT, "fix-commits")
if os.path.isdir(fc):
    per = defaultdict(lambda: {"ran": 0, "found": 0, "gone_after_fix": 0})
    for r in csv.DictReader(open(os.path.join(HERE, "fix-commits.csv"))):
        before = os.path.join(fc, r["id"], "before", "report.sarif")
        if not os.path.exists(before):
            continue
        files = [x for x in r["changed_files"].split(";") if x]
        found = any(flagged(load_findings(before), x, r["cwe"]) for x in files)
        after = os.path.join(fc, r["id"], "after", "report.sarif")
        gone = found and os.path.exists(after) and not any(flagged(load_findings(after), x, r["cwe"]) for x in files)
        for k in (r["source"], "all"):
            per[k]["ran"] += 1
            per[k]["found"] += found
            per[k]["gone_after_fix"] += gone
    if per:
        summary["fix_commits"] = dict(per)

if not summary:
    sys.exit(f"no results under {OUT}, run run_samples.sh / mutate/run_mutations.sh first")

os.makedirs(OUT, exist_ok=True)
json.dump(summary, open(os.path.join(OUT, "summary.json"), "w"), indent=2)
if args.save_baseline:
    json.dump(summary, open(os.path.join(HERE, "baseline.json"), "w"), indent=2)
    print("saved eval/baseline.json")


# compare with the baseline: the numbers that matter for each test
def headline(s):
    h = {}
    for t in ("samples", "owasp", "owasp_mutated"):
        if t in s:
            for k, v in s[t].items():
                h[f"{t} {k} score"] = v["score"]
                h[f"{t} {k} fpr"] = v["fpr"]
    for k, v in s.get("owasp_injected", {}).items():
        h[f"owasp_injected {k} flagged"] = v["rate"]
    for k, v in s.get("fix_commits", {}).items():
        h[f"fix_commits {k} found"] = round(v["found"] / max(1, v["ran"]), 3)
    return h


diffs = []
worse = False
if args.baseline:
    old, new = headline(json.load(open(args.baseline))), headline(summary)
    for k in sorted(set(old) & set(new)):
        d = new[k] - old[k]
        if abs(d) < 0.005:
            continue
        # for fpr lower is better, for everything else higher is better
        good = d < 0 if k.endswith("fpr") else d > 0
        diffs.append((k, old[k], new[k], good))
        # 2 points of slack so one flipped case doesn't fail it
        if not good and abs(d) > 0.02:
            worse = True
    if diffs:
        print(f"{'vs baseline':<38}{'before':>8}{'after':>8}")
        for k, o, n, good in diffs:
            print(f"{k:<38}{o:>8.0%}{n:>8.0%}  {'better' if good else 'WORSE'}")
    else:
        print("same as baseline")


# scoreboard page for showing the results
def pct(x):
    return f"{x:.0%}"


def score_table(title, note, rows, compare=None):
    out = [f"<h2>{html.escape(title)}</h2><p class=note>{html.escape(note)}</p><table><tr><th></th>"
           "<th>caught (tpr)</th><th>false alarms (fpr)</th><th>score</th></tr>"]
    for k, v in rows.items():
        cls = " class=total" if k == "all" else ""
        bar = f"<div class=bar><span style='width:{max(0, v['score']) * 100:.0f}%'></span></div>"
        out.append(f"<tr{cls}><td>{html.escape(k)}</td><td>{pct(v['tpr'])}</td><td>{pct(v['fpr'])}</td>"
                   f"<td>{pct(v['score'])}{bar}</td></tr>")
    out.append("</table>")
    return "".join(out)


parts = []
if "samples" in summary:
    parts.append(score_table("Our own files", "20 files we wrote, never published. The model can't have seen them.",
                             summary["samples"]))
if "owasp" in summary:
    parts.append(score_table("OWASP Benchmark", "Original cases, the 5 categories secpipe covers.", summary["owasp"]))
    same = summary["owasp_mutated"]["all"]["same_verdict"]
    parts.append(score_table("OWASP renamed + reshuffled",
                             f"Same logic, every name changed. Same answer on {pct(same)} of cases.",
                             summary["owasp_mutated"]))
if "owasp_injected" in summary:
    rows = "".join(f"<tr{' class=total' if k == 'all' else ''}><td>{k}</td><td>{v['cases']}</td><td>{pct(v['rate'])}</td></tr>"
                   for k, v in sorted(summary["owasp_injected"].items(), key=lambda x: (x[0] == "all", x[0])))
    parts.append("<h2>OWASP with injected bugs</h2><p class=note>Safe cases made vulnerable with one line. "
                 "The answer key still says safe, so a tool working from memory would miss them.</p>"
                 f"<table><tr><th></th><th>cases</th><th>flagged</th></tr>{rows}</table>")
if "fix_commits" in summary:
    names = {"vul4j": "old fixes (2013-2019)", "ghsa": "recent fixes (2025-2026)", "all": "all"}
    rows = "".join(f"<tr{' class=total' if k == 'all' else ''}><td>{names.get(k, k)}</td><td>{v['found']}/{v['ran']}</td>"
                   f"<td>{v['gone_after_fix']}/{v['found']}</td></tr>"
                   for k, v in sorted(summary["fix_commits"].items(), key=lambda x: (x[0] == "all", x[0])))
    parts.append("<h2>Real security fixes from GitHub</h2><p class=note>Scanned right before and after the real fix.</p>"
                 f"<table><tr><th></th><th>found before fix</th><th>gone after fix</th></tr>{rows}</table>")
if diffs:
    rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{pct(o)}</td><td>{pct(n)}</td>"
                   f"<td class={'good' if g else 'bad'}>{'better' if g else 'worse'}</td></tr>" for k, o, n, g in diffs)
    parts.insert(0, f"<h2>Change vs baseline</h2><table><tr><th></th><th>before</th><th>after</th><th></th></tr>{rows}</table>")

page = f"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>SecPipe Eval Scoreboard</title><style>
:root{{--bg:#fff;--fg:#1d1d1f;--muted:#6e6e73;--line:#e5e5ea;--accent:#2f6fde;--good:#1a7f37;--bad:#c62828}}
@media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{--bg:#16161a;--fg:#ececf1;--muted:#9a9aa3;--line:#2c2c33;--accent:#6c9cff;--good:#4cc36a;--bad:#ff6b6b}}}}
:root[data-theme=dark]{{--bg:#16161a;--fg:#ececf1;--muted:#9a9aa3;--line:#2c2c33;--accent:#6c9cff;--good:#4cc36a;--bad:#ff6b6b}}
body{{background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;max-width:760px;margin:0 auto;padding:24px 16px}}
h1{{margin:0 0 4px}} h2{{margin:32px 0 4px;font-size:18px}} .note{{color:var(--muted);margin:0 0 8px}}
table{{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}} th{{color:var(--muted);font-weight:500}}
tr.total td{{font-weight:600}} .bar{{height:4px;background:var(--line);border-radius:2px;margin-top:3px}}
.bar span{{display:block;height:100%;background:var(--accent);border-radius:2px}} .good{{color:var(--good)}} .bad{{color:var(--bad)}}
</style></head><body><h1>secpipe evaluation</h1><p class=note>score = caught minus false alarms. 0% is guessing, 100% is perfect.</p>
{''.join(parts)}</body></html>"""
open(os.path.join(OUT, "scoreboard.html"), "w").write(page)
print(f"wrote {os.path.join(OUT, 'summary.json')} and scoreboard.html")
sys.exit(1 if worse else 0)
