"""Seeded synthetic incident generator and one-click demo case loader."""

from __future__ import annotations

import base64
import csv
import email.policy
import io
import random
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

from sqlalchemy.orm import Session

from app.models.case import Case
from app.models.organization import Organization
from app.services.case_pipeline import analyze_case, create_case_record
from app.services.ingest import store_encrypted_evidence


def build_synthetic_evidence_bundle(
    seed: int = 42,
    baseline_multiplier: int = 1,
) -> tuple[dict[str, bytes], dict[str, object]]:
    """Generate deterministic multi-source attack + baseline logs and ground-truth metadata."""
    rng = random.Random(seed)  # nosec B311  # noqa: S311
    base_day = datetime(2026, 11, 20, 4, 0, 0, tzinfo=UTC)  # 09:30 IST

    # ------------------------------------------------------------------
    # 1. Linux auth.log: benign daytime logins + SSH brute force -> success -> sudo -> useradd
    # ------------------------------------------------------------------
    auth_lines: list[str] = []
    normal_users = ["opsadmin", "priya.nair", "deploy", "rohit.sharma"]
    office_ips = ["103.21.58.14", "103.21.58.20", "103.21.58.22"]

    for i in range(40 * baseline_multiplier):
        ts = base_day + timedelta(hours=rng.randint(0, 7), minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))
        user = rng.choice(normal_users)
        ip = rng.choice(office_ips)
        auth_lines.append(
            f"{ts.isoformat()} web-prod-01 sshd[{1200 + i}]: Accepted publickey for {user} from {ip} port {41000 + i} ssh2"
        )
        if i % 4 == 0:
            ts_sudo = ts + timedelta(minutes=2)
            auth_lines.append(
                f"{ts_sudo.isoformat()} web-prod-01 sudo[2{i:03d}]: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"
            )

    # SSH brute force & password spraying from 185.220.101.4
    atk_ip = "185.220.101.4"
    atk_start = base_day + timedelta(hours=16, minutes=10)  # 21:40 IST (off-hours)
    spray_targets = ["root", "admin", "ubuntu", "postgres", "opsadmin"]
    for i in range(18):
        ts = atk_start + timedelta(seconds=i * 12)
        target = spray_targets[i % len(spray_targets)]
        auth_lines.append(
            f"{ts.isoformat()} web-prod-01 sshd[{3100 + i}]: Failed password for invalid user {target} from {atk_ip} port {52000 + i} ssh2"
        )

    # Success after repeated failures -> sudo priv esc -> suspicious account creation
    t_breach = atk_start + timedelta(minutes=4)
    auth_lines.append(
        f"{t_breach.isoformat()} web-prod-01 sshd[3199]: Accepted password for opsadmin from {atk_ip} port 52990 ssh2"
    )
    auth_lines.append(
        f"{(t_breach + timedelta(seconds=35)).isoformat()} web-prod-01 sudo[3205]: opsadmin : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"
    )
    auth_lines.append(
        f"{(t_breach + timedelta(seconds=75)).isoformat()} web-prod-01 useradd[3210]: new user: name=svc_backup, UID=1009, GID=1009, home=/home/svc_backup, shell=/bin/bash"
    )

    # Off-hours admin login from a brand-new IP range (45.148.10.92)
    t_off = base_day + timedelta(hours=19, minutes=30)  # 01:00 IST
    auth_lines.append(
        f"{t_off.isoformat()} web-prod-01 sshd[3300]: Accepted password for rohit.sharma from 45.148.10.92 port 49812 ssh2"
    )

    # ------------------------------------------------------------------
    # 2. Nginx/Apache access.log: benign baseline + dir scanning + SQLi + XSS
    # ------------------------------------------------------------------
    web_lines: list[str] = []
    benign_paths = ["/", "/products", "/pricing", "/about", "/api/health", "/static/app.css", "/contact"]
    for _i in range(60 * baseline_multiplier):
        ts = base_day + timedelta(minutes=rng.randint(0, 600), seconds=rng.randint(0, 59))
        ip = f"106.51.{rng.randint(10, 40)}.{rng.randint(2, 240)}"
        path = rng.choice(benign_paths)
        web_lines.append(
            f'{ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" 200 {rng.randint(512, 8400)} "-" "Mozilla/5.0"'
        )

    scan_ip = "198.51.100.77"
    scan_start = base_day + timedelta(hours=11, minutes=5)
    scan_paths = [
        "/.env", "/wp-admin/install.php", "/phpmyadmin/", "/.git/config", "/backup.zip",
        "/admin/login", "/actuator/env", "/server-status", "/config.php.bak", "/api/v1/debug",
    ]
    for i, sp in enumerate(scan_paths):
        ts = scan_start + timedelta(seconds=i * 3)
        web_lines.append(
            f'{scan_ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {sp} HTTP/1.1" 404 196 "-" "nikto/2.1.6"'
        )

    sqli_ip = "203.0.113.88"
    sqli_paths = [
        "/api/orders?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--",
        "/login?user=admin%27%20OR%20%271%27=%271",
        "/search?q=test%27%3B%20SELECT%20SLEEP(5)--",
    ]
    for i, sp in enumerate(sqli_paths):
        ts = scan_start + timedelta(minutes=4, seconds=i * 8)
        web_lines.append(
            f'{sqli_ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {sp} HTTP/1.1" 500 412 "-" "sqlmap/1.7"'
        )

    xss_paths = [
        "/feedback?msg=%3Cscript%3Ealert(1)%3C/script%3E",
        "/profile?bio=%3Cimg%20src=x%20onerror=alert(document.cookie)%3E",
    ]
    for i, xp in enumerate(xss_paths):
        ts = scan_start + timedelta(minutes=6, seconds=i * 10)
        web_lines.append(
            f'{sqli_ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {xp} HTTP/1.1" 200 1204 "-" "Mozilla/5.0"'
        )

    # ------------------------------------------------------------------
    # 3. Windows Event Log CSV: 4624/4625/4672/4688/4720/1102
    # ------------------------------------------------------------------
    win_buf = io.StringIO()
    writer = csv.writer(win_buf)
    writer.writerow(["TimeCreated", "EventID", "MachineName", "TargetUserName", "IpAddress", "ProcessName", "CommandLine"])
    for _i in range(18 * baseline_multiplier):
        ts = base_day + timedelta(minutes=rng.randint(0, 480))
        writer.writerow([ts.isoformat(), "4624", "FIN-SRV-01", "priya.nair", "10.20.1.15", "", "Interactive logon"])

    win_atk_start = base_day + timedelta(hours=17, minutes=15)
    win_atk_ip = "91.214.124.55"
    for i in range(6):
        writer.writerow([(win_atk_start + timedelta(seconds=i * 9)).isoformat(), "4625", "FIN-SRV-01", "svc_admin", win_atk_ip, "", "Failed RDP logon"])
    writer.writerow([(win_atk_start + timedelta(minutes=2)).isoformat(), "4624", "FIN-SRV-01", "svc_admin", win_atk_ip, "", "Successful RDP logon"])
    writer.writerow([(win_atk_start + timedelta(minutes=2, seconds=5)).isoformat(), "4672", "FIN-SRV-01", "svc_admin", win_atk_ip, "", "Special privileges assigned to new logon"])
    writer.writerow([(win_atk_start + timedelta(minutes=3)).isoformat(), "4688", "FIN-SRV-01", "svc_admin", "", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAA="])
    writer.writerow([(win_atk_start + timedelta(minutes=4)).isoformat(), "4720", "FIN-SRV-01", "audit_helper$", "", "", "New local account created"])
    writer.writerow([(win_atk_start + timedelta(minutes=5)).isoformat(), "1102", "FIN-SRV-01", "svc_admin", "", "wevtutil.exe", "The audit log was cleared"])

    # ------------------------------------------------------------------
    # 4. Phishing .eml with SPF/DKIM/DMARC fail, Reply-To mismatch, IP URL & .xlsm attachment
    # ------------------------------------------------------------------
    msg = EmailMessage(policy=email.policy.default)
    msg["From"] = "Acme Finance Desk <finance@acme-india.example>"
    msg["Reply-To"] = "settlement@acme-lndia-verify.example"
    msg["Return-Path"] = "<bounce@mailer-relay-99.example>"
    msg["To"] = "accounts@sme-client.example"
    msg["Subject"] = "Urgent: Invoice Overdue - Verify Your Account & Wire Transfer Details"
    msg["Date"] = (base_day + timedelta(hours=9, minutes=22)).strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg["Received"] = "from unknown (HELO relay99.bad) (91.214.124.55) by mx.sme-client.example; Fri, 20 Nov 2026 13:22:00 +0000"
    msg["Authentication-Results"] = (
        "mx.sme-client.example; spf=fail smtp.mailfrom=mailer-relay-99.example; "
        "dkim=fail header.d=acme-india.example; dmarc=fail action=quarantine"
    )
    msg.set_content(
        "Dear Accounts Team,\n\n"
        "Please verify your vendor settlement portal immediately before 5 PM IST:\n"
        "http://91.214.124.55/portal/login.php?ref=overdue\n\n"
        "See attached macro-enabled invoice sheet.\n"
    )
    # Benign deterministic dummy payload representing an .xlsm attachment
    att_bytes = base64.b64decode(b"U0FNUExFX01BQ1JPX1BMQUNFSE9MREVSX0ZPUl9IQVNIX0VYVFJBQ1RJT04=")
    msg.add_attachment(
        att_bytes,
        maintype="application",
        subtype="vnd.ms-excel.sheet.macroEnabled.12",
        filename="Invoice_Overdue_2026.xlsm",
    )

    files = {
        "linux_auth.log": ("\n".join(auth_lines) + "\n").encode("utf-8"),
        "nginx_access.log": ("\n".join(web_lines) + "\n").encode("utf-8"),
        "windows_security_events.csv": win_buf.getvalue().encode("utf-8"),
        "phishing_invoice_lure.eml": msg.as_bytes(),
    }

    ground_truth = {
        "seed": seed,
        "expected_techniques": [
            "T1110",
            "T1078",
            "T1548",
            "T1190",
            "T1595",
            "T1070",
            "T1136",
            "T1566",
        ],
        "expected_detectors": [
            "brute_force",
            "success_after_failures",
            "login_new_ip",
            "off_hours_login",
            "privilege_escalation",
            "web_sqli",
            "web_xss",
            "web_scanner",
            "log_clearing",
            "suspicious_account_creation",
            "phishing_headers",
        ],
        "malicious_ips": ["185.220.101.4", "45.148.10.92", "198.51.100.77", "203.0.113.88", "91.214.124.55"],
        "compromised_accounts": ["opsadmin", "rohit.sharma", "svc_admin"],
        "backdoor_accounts": ["svc_backup", "audit_helper$"],
    }
    return files, ground_truth


def load_demo_case(
    db: Session,
    *,
    org: Organization,
    actor_id: str,
    actor_email: str,
) -> Case:
    """Create and analyze a realistic multi-vector demo incident case in one click."""
    files, _ = build_synthetic_evidence_bundle(seed=42, baseline_multiplier=1)
    case = create_case_record(
        db,
        org=org,
        actor_id=actor_id,
        actor_email=actor_email,
        title="Demo Incident: Multi-Stage Intrusion & Phishing Lure (Acme India SME)",
        description=(
            "Pre-loaded synthetic triage case combining Linux SSH brute-force -> compromise -> "
            "privilege escalation, Nginx directory scan + SQLi/XSS, Windows audit log clearing (1102), "
            "and a spoofed BEC phishing .eml."
        ),
        client_workspace="Demo Workspace",
        is_demo=True,
    )

    for fname, raw_bytes in files.items():
        store_encrypted_evidence(
            db,
            org=org,
            case=case,
            actor_id=actor_id,
            actor_email=actor_email,
            filename=fname,
            raw_bytes=raw_bytes,
        )

    analyze_case(db, case=case, actor_id=actor_id, actor_email=actor_email)
    return case
