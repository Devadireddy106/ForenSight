"""Evidence intake, validation, MIME sniffing, SHA-256 hashing, and AES-256-GCM encryption."""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

from fastapi import UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import (
    compute_sha256,
    decrypt_evidence,
    encrypt_evidence,
    unwrap_data_key,
)
from app.core.plans import check_upload_limit
from app.models.case import Case
from app.models.evidence import EvidenceFile
from app.models.organization import Organization
from app.services.custody import append_custody_entry

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".log", ".txt", ".csv", ".json", ".eml"})

# Signatures of binary/executable/archive formats that must never be accepted even if renamed
_FORBIDDEN_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"MZ",  # PE/EXE/DLL
    b"\x7fELF",  # ELF executable
    b"\xca\xfe\xba\xbe",  # Mach-O
    b"PK\x03\x04",  # ZIP / DOCX / XLSX / JAR (zip-bomb vector)
    b"PK\x05\x06",
    b"\x1f\x8b\x08",  # GZIP
    b"BZh",  # BZIP2
    b"\xfd7zXZ\x00",  # XZ
    b"Rar!\x1a\x07",  # RAR
    b"%PDF-",  # PDF
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"SQLite format 3",  # SQLite
)

_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


class EvidenceValidationError(ValueError):
    """Raised when uploaded evidence fails allowlist, MIME, size, or safety checks."""


def sanitize_filename(raw_filename: str | None) -> str:
    """Strip directory components and unsafe characters to prevent path traversal."""
    base = Path((raw_filename or "evidence.log").replace("\\", "/")).name
    base = _FILENAME_SAFE_RE.sub("_", base).strip("._")
    if not base:
        return "evidence.log"
    return base[:180]


def sniff_and_validate_evidence(filename: str, raw_bytes: bytes) -> tuple[str, str]:
    """Validate extension, binary magic bytes, text decodability, and basic format structure."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise EvidenceValidationError(
            f"Unsupported file extension '{ext or '(none)'}'. "
            f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    if not raw_bytes:
        raise EvidenceValidationError("Uploaded file is empty.")

    head = raw_bytes[:32]
    for magic in _FORBIDDEN_MAGIC_PREFIXES:
        if head.startswith(magic):
            raise EvidenceValidationError(
                "Binary, archive, or executable content rejected during MIME sniffing."
            )

    if b"\x00" in raw_bytes[:8192]:
        raise EvidenceValidationError(
            "Null-byte binary payload detected; only UTF-8/ASCII text log evidence is permitted."
        )

    try:
        text_sample = raw_bytes[:65536].decode("utf-8")
    except UnicodeDecodeError:
        try:
            text_sample = raw_bytes[:65536].decode("latin-1")
        except UnicodeDecodeError as exc:
            raise EvidenceValidationError("File is not readable text.") from exc

    if ext == ".json":
        stripped = text_sample.lstrip()
        if not (stripped.startswith("{") or stripped.startswith("[")):
            raise EvidenceValidationError("JSON evidence must start with '{' or '['.")
        if len(raw_bytes) <= 2_000_000:
            # Validate full JSON or NDJSON quickly for moderate files
            full_text = raw_bytes.decode("utf-8", errors="replace").strip()
            try:
                json.loads(full_text)
            except json.JSONDecodeError as err:
                # Allow NDJSON (one JSON object per line)
                lines = [ln for ln in full_text.splitlines()[:20] if ln.strip()]
                if not lines:
                    raise EvidenceValidationError("Empty JSON file.") from err
                for ln in lines:
                    try:
                        json.loads(ln)
                    except json.JSONDecodeError as exc:
                        raise EvidenceValidationError("Invalid JSON / NDJSON structure.") from exc
        return ext, "application/json"

    if ext == ".csv":
        lines = [ln for ln in text_sample.splitlines()[:10] if ln.strip()]
        if not lines:
            raise EvidenceValidationError("CSV evidence contains no rows.")
        try:
            next(csv.reader([lines[0]]))
        except csv.Error as exc:
            raise EvidenceValidationError("Malformed CSV header.") from exc
        return ext, "text/csv"

    if ext == ".eml":
        lower_head = text_sample[:4096].lower()
        if ":" not in text_sample[:1024] or not any(
            hdr in lower_head for hdr in ("from:", "received:", "subject:", "date:", "to:")
        ):
            raise EvidenceValidationError("File does not appear to be a valid RFC-5322 .eml message.")
        return ext, "message/rfc822"

    return ext, "text/plain"


async def read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes:
    """Read an uploaded file incrementally without exceeding max_bytes."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 256 * 1024
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise EvidenceValidationError(
                f"Upload exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def store_encrypted_evidence(
    db: Session,
    *,
    org: Organization,
    case: Case,
    actor_id: str | None,
    actor_email: str,
    filename: str,
    raw_bytes: bytes,
) -> EvidenceFile:
    """Hash, encrypt with per-case DEK, write ciphertext atomically, and log custody."""
    ok_size, msg_size = check_upload_limit(org.plan_tier, len(raw_bytes))
    if not ok_size:
        raise EvidenceValidationError(msg_size)

    safe_name = sanitize_filename(filename)
    ext, mime_type = sniff_and_validate_evidence(safe_name, raw_bytes)

    settings = get_settings()
    dek = unwrap_data_key(case.wrapped_dek, settings.master_key_bytes)
    sha256_hex = compute_sha256(raw_bytes)

    evidence_id = str(uuid.uuid4())
    rel_path = f"{case.id}/{evidence_id}.enc"
    aad = f"{org.id}:{case.id}:{evidence_id}".encode()
    ciphertext_blob = encrypt_evidence(raw_bytes, dek, aad=aad)

    dest_path = (settings.EVIDENCE_STORAGE_DIR / rel_path).resolve()
    base_dir = settings.EVIDENCE_STORAGE_DIR.resolve()
    if not dest_path.is_relative_to(base_dir):
        raise EvidenceValidationError("Invalid storage path resolved.")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.with_suffix(".enc.tmp")
    tmp_path.write_bytes(ciphertext_blob)
    tmp_path.replace(dest_path)

    evidence = EvidenceFile(
        id=evidence_id,
        case_id=case.id,
        org_id=org.id,
        uploaded_by_id=actor_id,
        original_filename=safe_name,
        storage_relpath=rel_path,
        file_ext=ext,
        mime_type=mime_type,
        size_bytes=len(raw_bytes),
        sha256_hex=sha256_hex,
        integrity_status="verified",
        last_verified_at=datetime.now(UTC),
    )
    db.add(evidence)
    db.flush()

    append_custody_entry(
        db,
        org_id=org.id,
        action="upload",
        actor_id=actor_id,
        actor_email=actor_email,
        case_id=case.id,
        evidence_id=evidence.id,
        details={
            "filename": safe_name,
            "sha256": sha256_hex,
            "size_bytes": len(raw_bytes),
            "mime_type": mime_type,
        },
    )
    return evidence


def decrypt_evidence_bytes(case: Case, evidence: EvidenceFile) -> bytes:
    """Decrypt stored ciphertext for an evidence item in memory only."""
    settings = get_settings()
    blob_path = (settings.EVIDENCE_STORAGE_DIR / evidence.storage_relpath).resolve()
    if not blob_path.exists():
        raise FileNotFoundError(f"Encrypted evidence blob missing for {evidence.id}")
    dek = unwrap_data_key(case.wrapped_dek, settings.master_key_bytes)
    aad = f"{case.org_id}:{case.id}:{evidence.id}".encode()
    blob = blob_path.read_bytes()
    return decrypt_evidence(blob, dek, aad=aad)


def verify_evidence_integrity(
    db: Session,
    *,
    case: Case,
    evidence: EvidenceFile,
    actor_id: str | None,
    actor_email: str,
    log_custody: bool = True,
) -> tuple[bool, str]:
    """Decrypt evidence blob in memory, recompute SHA-256, and compare to stored hash."""
    now = datetime.now(UTC)
    settings = get_settings()
    blob_path = (settings.EVIDENCE_STORAGE_DIR / evidence.storage_relpath).resolve()
    if not blob_path.exists():
        evidence.integrity_status = "missing"
        evidence.last_verified_at = now
        if log_custody:
            append_custody_entry(
                db,
                org_id=case.org_id,
                action="verify",
                actor_id=actor_id,
                actor_email=actor_email,
                case_id=case.id,
                evidence_id=evidence.id,
                details={"result": "missing", "expected_sha256": evidence.sha256_hex},
            )
        return False, "Encrypted evidence file missing on storage."

    try:
        dek = unwrap_data_key(case.wrapped_dek, settings.master_key_bytes)
        aad = f"{case.org_id}:{case.id}:{evidence.id}".encode()
        plaintext = decrypt_evidence(blob_path.read_bytes(), dek, aad=aad)
        actual_hash = compute_sha256(plaintext)
        matched = actual_hash == evidence.sha256_hex
    except Exception:
        evidence.integrity_status = "tampered"
        evidence.last_verified_at = now
        if log_custody:
            append_custody_entry(
                db,
                org_id=case.org_id,
                action="verify",
                actor_id=actor_id,
                actor_email=actor_email,
                case_id=case.id,
                evidence_id=evidence.id,
                details={"result": "tampered_or_corrupt", "expected_sha256": evidence.sha256_hex},
            )
        return False, "AES-GCM authentication failed or ciphertext was altered."

    evidence.integrity_status = "verified" if matched else "tampered"
    evidence.last_verified_at = now
    if log_custody:
        append_custody_entry(
            db,
            org_id=case.org_id,
            action="verify",
            actor_id=actor_id,
            actor_email=actor_email,
            case_id=case.id,
            evidence_id=evidence.id,
            details={
                "result": evidence.integrity_status,
                "expected_sha256": evidence.sha256_hex,
                "actual_sha256": actual_hash,
            },
        )
    if matched:
        return True, f"SHA-256 verified ({actual_hash[:16]}...)."
    return False, f"SHA-256 mismatch: expected {evidence.sha256_hex}, got {actual_hash}."


def verify_all_case_evidence(
    db: Session,
    *,
    case: Case,
    actor_id: str | None,
    actor_email: str,
) -> dict[str, object]:
    """Verify every encrypted evidence file in a case and return a summary."""
    items = list(
        db.execute(
            select(EvidenceFile).where(
                EvidenceFile.case_id == case.id, EvidenceFile.org_id == case.org_id
            )
        )
        .scalars()
        .all()
    )
    results: list[dict[str, object]] = []
    all_ok = True
    for item in items:
        ok, message = verify_evidence_integrity(
            db,
            case=case,
            evidence=item,
            actor_id=actor_id,
            actor_email=actor_email,
            log_custody=True,
        )
        if not ok:
            all_ok = False
        results.append(
            {
                "evidence_id": item.id,
                "filename": item.original_filename,
                "verified": ok,
                "status": item.integrity_status,
                "message": message,
            }
        )
    return {"all_verified": all_ok, "count": len(items), "items": results}


def read_text_stream_for_parsing(case: Case, evidence: EvidenceFile) -> io.StringIO:
    """Decrypt an evidence file into an in-memory StringIO stream."""
    raw = decrypt_evidence_bytes(case, evidence)
    return io.StringIO(raw.decode("utf-8", errors="replace"))
