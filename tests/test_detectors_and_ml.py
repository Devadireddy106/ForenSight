"""Tests for all 10 rule-based detectors, IsolationForest ML anomaly signal, and 50k benchmark."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from app.services.demo import build_synthetic_evidence_bundle
from app.services.detection import EventRecord, run_all_detectors
from app.services.parsers import parse_evidence_bytes
from app.services.timeline import build_collapsed_timeline


def test_all_detectors_and_ml_signal_on_synthetic_corpus() -> None:
    files, gt = build_synthetic_evidence_bundle(seed=42, baseline_multiplier=1)
    events: list[EventRecord] = []
    idx = 1
    for fname, raw in files.items():
        res = parse_evidence_bytes(fname, raw)
        for ev in res.events:
            events.append(
                EventRecord(
                    id=idx,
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
            idx += 1

    findings = run_all_detectors(events)
    triggered_detectors = {f.detector_id for f in findings}
    expected_detectors = set(gt["expected_detectors"])  # type: ignore[arg-type]
    assert expected_detectors <= triggered_detectors

    ml_findings = [f for f in findings if f.is_ml_anomaly]
    assert len(ml_findings) >= 1
    assert "NOT PROOF OF COMPROMISE" in ml_findings[0].plain_english_explanation
    assert "request_rate=" in ml_findings[0].plain_english_explanation


def test_individual_detector_precision_cases() -> None:
    base = datetime(2026, 11, 20, 6, 0, 0, tzinfo=UTC)  # 11:30 IST (business hours)
    events: list[EventRecord] = []
    eid = 1

    # 1. Brute force + 2. Success after failures
    for i in range(6):
        events.append(
            EventRecord(
                id=eid, timestamp=base + timedelta(seconds=i * 10), source="linux_auth",
                host="srv1", user="deploy", src_ip="198.51.100.9", action="ssh_login",
                status="failure", raw_ref=f"L{eid}", meta={},
            )
        )
        eid += 1
    events.append(
        EventRecord(
            id=eid, timestamp=base + timedelta(minutes=2), source="linux_auth",
            host="srv1", user="deploy", src_ip="198.51.100.9", action="ssh_login",
            status="success", raw_ref=f"L{eid}", meta={},
        )
    )
    eid += 1

    # 3. Baseline IP vs New IP + 4. Off-hours login (21:00 UTC = 02:30 IST)
    events.append(
        EventRecord(
            id=eid, timestamp=base, source="linux_auth", host="srv1", user="rohit",
            src_ip="103.21.58.10", action="ssh_login", status="success", raw_ref=f"L{eid}", meta={},
        )
    )
    eid += 1
    events.append(
        EventRecord(
            id=eid, timestamp=base.replace(hour=21), source="linux_auth", host="srv1", user="rohit",
            src_ip="45.148.10.22", action="ssh_login", status="success", raw_ref=f"L{eid}", meta={},
        )
    )
    eid += 1

    findings = run_all_detectors(events)
    det_ids = {f.detector_id for f in findings}
    assert {"brute_force", "success_after_failures", "login_new_ip", "off_hours_login"} <= det_ids


def test_50k_events_under_3_seconds() -> None:
    files, _ = build_synthetic_evidence_bundle(seed=42, baseline_multiplier=420)
    t0 = time.perf_counter()
    events: list[EventRecord] = []
    eid = 1
    for fname, raw in files.items():
        res = parse_evidence_bytes(fname, raw)
        for ev in res.events:
            events.append(
                EventRecord(
                    id=eid,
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
            eid += 1

    findings = run_all_detectors(events)
    timeline = build_collapsed_timeline(events, findings, mask_pii=True)
    elapsed = time.perf_counter() - t0

    assert len(events) >= 48000
    assert len(findings) >= 10
    assert len(timeline) >= 5
    assert elapsed < 3.0, f"50k pipeline took {elapsed:.2f}s (must be < 3.0s)"
