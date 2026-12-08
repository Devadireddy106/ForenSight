"""Generate seeded synthetic multi-source attack logs and ground truth JSON."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.demo import build_synthetic_evidence_bundle  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate seeded synthetic logs for ForenSight.")
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed (default: 42)")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("sample_data"),
        help="Output directory for synthetic log files and ground_truth.json",
    )
    parser.add_argument(
        "--baseline-multiplier",
        type=int,
        default=1,
        help="Scale benign baseline traffic volume",
    )
    args = parser.parse_args()

    files, ground_truth = build_synthetic_evidence_bundle(
        seed=args.seed, baseline_multiplier=args.baseline_multiplier
    )
    args.out_dir.mkdir(parents=True, exist_ok=True)

    for fname, content in files.items():
        (args.out_dir / fname).write_bytes(content)

    (args.out_dir / "ground_truth.json").write_text(
        json.dumps(ground_truth, indent=2), encoding="utf-8"
    )
    print(f"Generated {len(files)} synthetic log files + ground_truth.json in {args.out_dir}")


if __name__ == "__main__":
    main()
