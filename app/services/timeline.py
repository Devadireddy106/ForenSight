"""Unified chronological attack timeline, repeat collapsing, and kill-chain summary."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.services.detection import DetectedFinding, EventRecord
from app.services.privacy import mask_ip, mask_text_pii, mask_username

_KILL_CHAIN_ORDER = [
    ("Reconnaissance", {"T1595"}),
    ("Initial Access & Credential Abuse", {"T1110", "T1078", "T1190", "T1566"}),
    ("Privilege Escalation", {"T1068", "T1548"}),
    ("Persistence", {"T1136"}),
    ("Defense Evasion", {"T1070"}),
    ("Statistical Anomalies (ML)", {"ML-ANOMALY"}),
]


@dataclass
class TimelineEntry:
    """Collapsed chronological timeline entry suitable for UI and PDF rendering."""

    start_time: datetime
    end_time: datetime
    source: str
    actor_user: str
    src_ip: str
    action: str
    status: str
    count: int
    summary: str
    severity: str
    attack_technique_id: str
    sample_event_ids: list[int]


def build_collapsed_timeline(
    events: list[EventRecord],
    findings: list[DetectedFinding],
    *,
    mask_pii: bool = False,
    max_entries: int = 120,
) -> list[TimelineEntry]:
    """Collapse noisy repeated events within 15-min windows into a readable timeline."""
    if not events:
        return []

    event_to_finding: dict[int, DetectedFinding] = {}
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in findings:
        for eid in f.evidence_event_ids:
            prev = event_to_finding.get(eid)
            if prev is None or sev_order.get(f.severity, 5) < sev_order.get(prev.severity, 5):
                event_to_finding[eid] = f

    sorted_events = sorted(events, key=lambda e: e.timestamp)

    # Filter out routine low-signal benign noise when we have high-volume logs (>500 events),
    # while always keeping finding-linked events, failures, escalations, clears, creations, and emails.
    high_volume = len(sorted_events) > 500
    clusters: list[dict[str, object]] = []

    for ev in sorted_events:
        linked_finding = event_to_finding.get(ev.id)
        is_notable = (
            linked_finding is not None
            or ev.status in {"failure", "cleared", "created"}
            or ev.action in {"sudo_exec", "su_exec", "win_special_privileges", "email_received"}
        )
        if high_volume and not is_notable:
            continue

        key = (ev.source, ev.src_ip, ev.user, ev.action, ev.status)
        if clusters:
            last = clusters[-1]
            if (
                last["key"] == key
                and (ev.timestamp - last["end_time"]) <= timedelta(minutes=15)  # type: ignore[operator]
            ):
                last["end_time"] = ev.timestamp
                last["count"] = int(last["count"]) + 1  # type: ignore[arg-type]
                ids: list[int] = last["event_ids"]  # type: ignore[assignment]
                if len(ids) < 25:
                    ids.append(ev.id)
                if linked_finding is not None:
                    cur_f: DetectedFinding | None = last["finding"]  # type: ignore[assignment]
                    if cur_f is None or sev_order.get(linked_finding.severity, 5) < sev_order.get(
                        cur_f.severity, 5
                    ):
                        last["finding"] = linked_finding
                continue

        clusters.append(
            {
                "key": key,
                "start_time": ev.timestamp,
                "end_time": ev.timestamp,
                "source": ev.source,
                "user": ev.user,
                "src_ip": ev.src_ip,
                "action": ev.action,
                "status": ev.status,
                "count": 1,
                "event_ids": [ev.id],
                "finding": linked_finding,
                "sample_meta": ev.meta,
            }
        )

    entries: list[TimelineEntry] = []
    for cl in clusters[:max_entries]:
        count = int(cl["count"])  # type: ignore[arg-type]
        raw_user = str(cl["user"])
        raw_ip = str(cl["src_ip"])
        user_disp = mask_username(raw_user) if mask_pii else raw_user
        ip_disp = mask_ip(raw_ip) if mask_pii else raw_ip
        finding: DetectedFinding | None = cl["finding"]  # type: ignore[assignment]

        action = str(cl["action"])
        status = str(cl["status"])
        meta: dict[str, object] = cl["sample_meta"]  # type: ignore[assignment]
        extra = ""
        if action == "http_request" and meta.get("path"):
            extra = f" path={str(meta['path'])[:60]} (HTTP {meta.get('http_status', '')})"
        elif action == "email_received" and meta.get("subject"):
            extra = f" subject='{str(meta['subject'])[:60]}'"
        elif action == "sudo_exec" and meta.get("command"):
            extra = f" cmd='{str(meta['command'])[:60]}'"

        summary = (
            f"{count}x {action} [{status}]"
            + (f" user={user_disp}" if user_disp else "")
            + (f" from {ip_disp}" if ip_disp else "")
            + extra
        )
        if mask_pii:
            summary = mask_text_pii(summary)

        entries.append(
            TimelineEntry(
                start_time=cl["start_time"],  # type: ignore[arg-type]
                end_time=cl["end_time"],  # type: ignore[arg-type]
                source=str(cl["source"]),
                actor_user=user_disp,
                src_ip=ip_disp,
                action=action,
                status=status,
                count=count,
                summary=summary,
                severity=finding.severity if finding else "info",
                attack_technique_id=finding.attack_technique_id if finding else "-",
                sample_event_ids=list(cl["event_ids"]),  # type: ignore[arg-type]
            )
        )
    return entries


def build_case_analytics(
    events: list[EventRecord],
    findings: list[DetectedFinding],
    *,
    mask_pii: bool = False,
) -> dict[str, object]:
    """Compute severity overview, kill-chain stages, top source IPs, and affected accounts."""
    sev_counts = Counter(f.severity for f in findings)
    ip_counts = Counter(e.src_ip for e in events if e.src_ip)
    user_counts = Counter(e.user for e in events if e.user and e.user != "-")

    top_ips = [
        {"ip": mask_ip(ip) if mask_pii else ip, "events": cnt}
        for ip, cnt in ip_counts.most_common(8)
    ]
    affected_accounts = [
        {"user": mask_username(u) if mask_pii else u, "events": cnt}
        for u, cnt in user_counts.most_common(8)
    ]

    kill_chain: list[dict[str, object]] = []
    for stage_name, tech_ids in _KILL_CHAIN_ORDER:
        stage_findings = [f for f in findings if f.attack_technique_id in tech_ids]
        kill_chain.append(
            {
                "stage": stage_name,
                "active": len(stage_findings) > 0,
                "count": len(stage_findings),
                "techniques": sorted({f.attack_technique_id for f in stage_findings}),
            }
        )

    return {
        "total_events": len(events),
        "total_findings": len(findings),
        "severity_counts": {
            "critical": sev_counts.get("critical", 0),
            "high": sev_counts.get("high", 0),
            "medium": sev_counts.get("medium", 0),
            "low": sev_counts.get("low", 0),
            "info": sev_counts.get("info", 0),
        },
        "top_ips": top_ips,
        "affected_accounts": affected_accounts,
        "kill_chain": kill_chain,
    }
