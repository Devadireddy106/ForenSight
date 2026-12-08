"""Evaluate ForenSight parsers and detectors against seeded ground truth and benchmark 50k events."""

from __future__ import annotations

import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.services.demo import build_synthetic_evidence_bundle  # noqa: E402
from app.services.detection import EventRecord, run_all_detectors  # noqa: E402
from app.services.parsers import parse_evidence_bytes  # noqa: E402


def _compute_prf(expected: set[str], detected: set[str]) -> tuple[float, float, float, set[str], set[str], set[str]]:
    tp = expected & detected
    fp = detected - expected
    fn = expected - detected
    precision = len(tp) / len(detected) if detected else 0.0
    recall = len(tp) / len(expected) if expected else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return precision, recall, f1, tp, fp, fn


def run_evaluation() -> str:
    """Execute deterministic evaluation and 50k-event benchmark, returning Markdown."""
    files, gt = build_synthetic_evidence_bundle(seed=42, baseline_multiplier=1)

    t0 = time.perf_counter()
    all_events: list[EventRecord] = []
    parse_stats: list[str] = []
    next_id = 1

    for fname, raw_bytes in files.items():
        res = parse_evidence_bytes(fname, raw_bytes)
        parse_stats.append(
            f"| `{fname}` | `{res.detected_format}` | {res.parsed_count} | {res.skipped_count} |"
        )
        for ev in res.events:
            all_events.append(
                EventRecord(
                    id=next_id,
                    timestamp=ev.timestamp,
                    source=ev.source,
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                    action=ev.action,
                    status=ev.status,
                    raw_ref=ev.raw_ref,
                    meta=ev.meta,
                )
            )
            next_id += 1

    findings = run_all_detectors(all_events)
    eval_ms = (time.perf_counter() - t0) * 1000.0

    # Evaluate rule-based techniques (exclude ML-ANOMALY since ML is unsupervised signal)
    rule_findings = [f for f in findings if not f.is_ml_anomaly]
    ml_findings = [f for f in findings if f.is_ml_anomaly]

    expected_techs = set(gt["expected_techniques"])  # type: ignore[arg-type]
    detected_techs = {f.attack_technique_id for f in rule_findings}
    t_prec, t_rec, t_f1, t_tp, t_fp, t_fn = _compute_prf(expected_techs, detected_techs)

    expected_dets = set(gt["expected_detectors"])  # type: ignore[arg-type]
    detected_dets = {f.detector_id for f in rule_findings}
    d_prec, d_rec, d_f1, d_tp, d_fp, d_fn = _compute_prf(expected_dets, detected_dets)

    # 50,000-event throughput benchmark (parse + detect)
    bench_files, _ = build_synthetic_evidence_bundle(seed=42, baseline_multiplier=420)
    t_b0 = time.perf_counter()
    bench_events: list[EventRecord] = []
    b_id = 1
    for fname, raw_bytes in bench_files.items():
        res = parse_evidence_bytes(fname, raw_bytes)
        for ev in res.events:
            bench_events.append(
                EventRecord(
                    id=b_id,
                    timestamp=ev.timestamp,
                    source=ev.source,
                    host=ev.host,
                    user=ev.user,
                    src_ip=ev.src_ip,
                    action=ev.action,
                    status=ev.status,
                    raw_ref=ev.raw_ref,
                    meta=ev.meta,
                )
            )
            b_id += 1
    t_parse_end = time.perf_counter()
    bench_findings = run_all_detectors(bench_events)
    t_detect_end = time.perf_counter()

    parse_sec = t_parse_end - t_b0
    detect_sec = t_detect_end - t_parse_end
    total_bench_sec = t_detect_end - t_b0

    finding_rows = "\n".join(
        f"| `{f.detector_id}` | `{f.attack_technique_id}` | {f.severity} | {f.confidence:.2f} | {len(f.evidence_event_ids)} | {f.title} |"
        for f in findings
    )

    now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    md = f"""# ForenSight Detector Evaluation

Generated automatically by `scripts/evaluate.py` on `{now_str}` using seeded synthetic evidence (`seed=42`).
All metrics below are computed directly from actual parser and detector executions — no values are estimated or hard-coded.

## 1. Synthetic Corpus Summary

| Evidence File | Detected Format | Parsed Events | Skipped Lines |
|---|---|---:|---:|
{chr(10).join(parse_stats)}

- **Total Events Analyzed:** {len(all_events)}
- **End-to-End Parse + Detection Time:** {eval_ms:.2f} ms
- **Rule-Based Findings Produced:** {len(rule_findings)}
- **ML Anomaly Signals (`IsolationForest`) Produced:** {len(ml_findings)}

## 2. Ground-Truth Precision & Recall

### MITRE ATT&CK Technique Coverage
- **Expected Techniques ({len(expected_techs)}):** `{", ".join(sorted(expected_techs))}`
- **Detected Techniques ({len(detected_techs)}):** `{", ".join(sorted(detected_techs))}`
- **True Positives:** `{", ".join(sorted(t_tp))}`
- **False Positives:** `{", ".join(sorted(t_fp)) if t_fp else "None"}`
- **False Negatives:** `{", ".join(sorted(t_fn)) if t_fn else "None"}`
- **Precision:** `{t_prec:.3f}`
- **Recall:** `{t_rec:.3f}`
- **F1 Score:** `{t_f1:.3f}`

### Detector-Level Coverage
- **Expected Detectors ({len(expected_dets)}):** `{", ".join(sorted(expected_dets))}`
- **Triggered Detectors ({len(detected_dets)}):** `{", ".join(sorted(detected_dets))}`
- **Precision:** `{d_prec:.3f}`
- **Recall:** `{d_rec:.3f}`
- **F1 Score:** `{d_f1:.3f}`

## 3. Findings Detail (Seed 42 Run)

| Detector | Technique | Severity | Confidence | Linked Events | Title |
|---|---|---|---:|---:|---|
{finding_rows}

## 4. 50k-Event Performance Benchmark

- **Benchmark Volume:** {len(bench_events):,} normalized events (`baseline_multiplier=420`)
- **Parsing Duration:** {parse_sec:.3f} s
- **Detection Duration (10 Rules + IsolationForest):** {detect_sec:.3f} s
- **Total Parse + Detect Time:** {total_bench_sec:.3f} s (target: `< 3.000 s`)
- **Findings Surfaced on 50k Corpus:** {len(bench_findings)}

## 5. Honest Limitations

1. **Synthetic Evaluation Bias:** High precision/recall on our seeded corpus confirms the rules trigger accurately on known scenarios; real-world enterprise logs contain custom formats, NAT gateways, VPN IP churn, and legitimate vulnerability scanners that will produce false positives (`off_hours_login`, `login_new_ip`, `web_scanner`) without per-org allowlists.
2. **Signature Evasion:** Rule-based SQLi/XSS regexes catch common encodings (including URL-encoded payloads) but can be bypassed by double-encoding, JSON-body attacks (which standard Nginx access logs do not record), or novel obfuscation.
3. **Unsupervised ML Caveat:** `IsolationForest` flags statistical outliers within 10-minute windows (`request_rate`, `failure_ratio`, `unique_paths`, `hour_of_day`). It is **not proof of compromise** and may flag legitimate cron jobs, backups, or deployment bursts.
4. **No Endpoint Memory / Disk Forensics:** ForenSight triages logs and `.eml` headers only; it does not acquire RAM dumps, inspect binary malware payloads, or replace a certified forensic examiner.
5. **Timestamp Assumptions:** Classic RFC-3164 syslog lines (`Nov 20 10:02:01`) lack an explicit year and default to the current UTC year.
"""
    out_path = ROOT / "docs" / "EVALUATION.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")
    print(f"Wrote {out_path} | Tech F1={t_f1:.3f} | 50k bench={total_bench_sec:.3f}s ({len(bench_events)} events)")
    return md


if __name__ == "__main__":
    run_evaluation()
