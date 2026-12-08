#!/usr/bin/env python3
"""Write a deterministic synthetic Glassmere badge log as CSV.

The file includes planted_anomaly and anomaly_type. Those columns are labels
for evaluation. The detector does not use them as features.

Example:
    python scripts/generate_logs.py --output data/synthetic_badge_events.csv --seed 42
"""

from __future__ import annotations

import argparse
from pathlib import Path

from detector.synthetic import SEED, generate_events, summarize


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a synthetic badge-access log.")
    parser.add_argument("--output", type=Path, default=Path("data/synthetic_badge_events.csv"))
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    frame = generate_events(seed=args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(args.output, index=False)
    print(summarize(frame))
    print(f"wrote {len(frame)} events to {args.output}")


if __name__ == "__main__":
    main()
