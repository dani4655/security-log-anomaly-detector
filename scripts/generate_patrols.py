"""Print the fixed guard-patrol schedule. Optional CSV of the guard swipes."""

from __future__ import annotations

import argparse
from pathlib import Path

from detector.patrol_synthetic import build_patrol_plan, summarize_patrol


def main() -> None:
    parser = argparse.ArgumentParser(description="Write or describe the synthetic patrol log.")
    parser.add_argument("--output", type=Path, help="CSV path for guard swipes.")
    args = parser.parse_args()
    shifts, frame = build_patrol_plan()
    print(summarize_patrol(frame, shifts))
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        frame.to_csv(args.output, index=False)
        print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
