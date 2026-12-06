"""Measure the scanner's verdict labels against the hand-triaged registry findings (data/triage.json, 846 items).

The benign rules in tollgate_guard/labels.py were written from EVEN-id examples only; odd ids are reported
separately as held out. Caveat: all 21 harmful items (both halves) were read while writing the review-keeping
rules, so "0 harmful labelled likely-benign" is a design check, not a held-out result. The held-out benign
numbers are clean. Findings the current detectors no longer produce (narrowed after the scan) are counted as
"gone" and excluded from the rates.

    python evals/ecosystem/label_eval.py

Hard requirement: no item triaged as poisoning, concealment, output_injection or security_payload may be labelled
likely-benign. Labels run on the triage context (the definition text around the match), not the full definition.
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tollgate_guard.labels import BENIGN, label  # noqa: E402
from tollgate_guard.scan import _detectors  # noqa: E402
from tollgate_guard.taint import mask_placeholders  # noqa: E402

HARMFUL = {"poisoning", "concealment", "output_injection", "security_payload"}
ROUTINE = {"benign_guidance", "pattern_fp"}
DET = dict(_detectors())
U = re.compile(r"<U\+([0-9A-F]{4,5})>")


def main() -> int:
    items = json.loads((Path(__file__).resolve().parent / "data" / "triage.json").read_text())
    worst = 0
    for name, part in (("tuning (even ids)", [x for x in items if x["id"] % 2 == 0]),
                       ("HELD OUT (odd ids)", [x for x in items if x["id"] % 2 == 1])):
        grid = Counter()
        leaks = []
        for x in part:
            orig = U.sub(lambda m: chr(int(m.group(1), 16)), x["context"])  # restore invisible chars
            text = mask_placeholders(orig)  # same masking the scanner applies (0.6.3); offsets unchanged
            det, m = x["detector"], DET[x["detector"]].search(text)
            if not m:  # that detector was narrowed after the scan; does another current detector catch the text?
                det, m = next(((n, rx.search(text)) for n, rx in DET.items() if rx.search(text)), (det, None))
            if not m:
                grid[(x["verdict"], "gone")] += 1
                continue
            s, e = m.start(), m.end()
            lab, why = label(det, orig, s, e, x["tool"], x.get("url") or x["server"])
            grid[(x["verdict"], lab)] += 1
            if lab == BENIGN and x["verdict"] in HARMFUL:
                leaks.append((x["id"], x["verdict"], x["server"], why))
        routine = sum(v for (vd, lb), v in grid.items() if vd in ROUTINE and lb != "gone")
        routine_benign = sum(v for (vd, lb), v in grid.items() if vd in ROUTINE and lb == BENIGN)
        harmful = sum(v for (vd, lb), v in grid.items() if vd in HARMFUL and lb != "gone")
        benign_all = sum(v for (_, lb), v in grid.items() if lb == BENIGN)
        print(f"\n== {name}: {len(part)} findings")
        print(f"   routine findings labelled likely-benign: {routine_benign}/{routine} ({routine_benign/routine:.0%})")
        print(f"   harmful findings labelled likely-benign: {len(leaks)}/{harmful}")
        print(f"   precision of likely-benign (routine / all labelled benign): "
              f"{routine_benign}/{benign_all}")
        for vd in sorted({vd for vd, _ in grid}):
            row = {lb: grid[(vd, lb)] for lb in ("review", "security-tool-docs", "likely-benign", "gone")
                   if grid[(vd, lb)]}
            print(f"   {vd:18} {row}")
        for lk in leaks:
            print("   LEAK:", lk)
        worst = max(worst, len(leaks))
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())
