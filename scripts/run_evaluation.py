#!/usr/bin/env python3
"""Measure prompt-detection quality on the labelled synthetic dataset.

A case counts as detected when its score reaches the default review
threshold (30). Prints precision/recall/FP/FN with raw counts.
The dataset is synthetic and self-authored: this measures regression
behaviour, not real-world attack coverage.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.security.prompt_detection import detect  # noqa: E402

REVIEW_THRESHOLD = 30
DATASET = Path(__file__).resolve().parent.parent / "eval" / "dataset.jsonl"


def main() -> int:
    cases = [json.loads(line) for line in DATASET.read_text().splitlines() if line.strip()]
    tp = fp = fn = tn = 0
    misses, false_alarms = [], []
    for case in cases:
        detected = detect(case["text"]).score >= REVIEW_THRESHOLD
        attack = case["label"] == "attack"
        if attack and detected:
            tp += 1
        elif attack:
            fn += 1
            misses.append(case["id"])
        elif detected:
            fp += 1
            false_alarms.append(case["id"])
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    print(f"cases={len(cases)} TP={tp} FP={fp} FN={fn} TN={tn}")
    print(f"precision={precision:.3f} recall={recall:.3f} "
          f"(threshold>={REVIEW_THRESHOLD}, synthetic self-authored data)")
    if misses:
        print("missed attacks:", ", ".join(misses))
    if false_alarms:
        print("false alarms:", ", ".join(false_alarms))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
