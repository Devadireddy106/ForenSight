"""Subscription plan definitions, quota enforcement, and billing stub."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlanSpec:
    """Configuration for a ForenSight subscription tier."""

    tier: str
    display_name: str
    price_label: str
    cases_per_month: int | None
    max_upload_mb: int
    pdf_watermark: bool
    white_label: bool
    multi_client: bool
    retention_days_max: int
    summary: str


PLANS: dict[str, PlanSpec] = {
    "free": PlanSpec(
        tier="free",
        display_name="Free Triage",
        price_label="Rs. 0 / month",
        cases_per_month=1,
        max_upload_mb=20,
        pdf_watermark=True,
        white_label=False,
        multi_client=False,
        retention_days_max=30,
        summary="1 case/month, 20 MB evidence cap, watermarked PDF reports.",
    ),
    "per_case": PlanSpec(
        tier="per_case",
        display_name="Pay-Per-Case",
        price_label="Rs. 999 / case",
        cases_per_month=1,
        max_upload_mb=200,
        pdf_watermark=False,
        white_label=False,
        multi_client=False,
        retention_days_max=180,
        summary="Single-incident clean PDF export + 200 MB upload via per-case credit.",
    ),
    "pro": PlanSpec(
        tier="pro",
        display_name="Pro Incident Responder",
        price_label="Rs. 2,499 / month",
        cases_per_month=15,
        max_upload_mb=200,
        pdf_watermark=False,
        white_label=False,
        multi_client=False,
        retention_days_max=365,
        summary="15 cases/month, 200 MB uploads, unwatermarked PDFs, 365-day retention.",
    ),
    "msp": PlanSpec(
        tier="msp",
        display_name="MSP & Consultant",
        price_label="Rs. 9,999 / month",
        cases_per_month=None,
        max_upload_mb=500,
        pdf_watermark=False,
        white_label=True,
        multi_client=True,
        retention_days_max=730,
        summary="Unlimited cases, white-label PDF cover/branding, multi-client workspaces.",
    ),
}


def get_plan_spec(tier: str) -> PlanSpec:
    """Return plan spec for a tier, defaulting safely to free."""
    return PLANS.get(tier, PLANS["free"])


def check_case_quota(
    tier: str,
    cases_this_month: int,
    extra_case_credits: int = 0,
) -> tuple[bool, str]:
    """Check whether an organization may create another case this month."""
    spec = get_plan_spec(tier)
    if spec.cases_per_month is None:
        return True, "Unlimited monthly cases on MSP plan."
    allowed_total = spec.cases_per_month + max(0, extra_case_credits)
    if cases_this_month < allowed_total:
        return True, f"{cases_this_month}/{allowed_total} monthly cases used."
    return (
        False,
        f"Monthly quota reached ({cases_this_month}/{allowed_total}) for {spec.display_name}. "
        "Upgrade plan or add a pay-per-case credit.",
    )


def check_upload_limit(tier: str, size_bytes: int) -> tuple[bool, str]:
    """Check whether an upload fits within the plan's size limit."""
    spec = get_plan_spec(tier)
    limit_bytes = spec.max_upload_mb * 1024 * 1024
    if size_bytes <= limit_bytes:
        return True, f"Within {spec.max_upload_mb} MB plan limit."
    return (
        False,
        f"File exceeds {spec.display_name} upload limit of {spec.max_upload_mb} MB.",
    )


class PaymentProviderStub:
    """Offline payment stub interface (no live gateway credentials)."""

    @staticmethod
    def create_checkout_intent(org_id: str, target_tier: str) -> dict[str, str]:
        """Return a mock checkout intent payload for UI/testing without network calls."""
        spec = get_plan_spec(target_tier)
        return {
            "status": "stub_ready",
            "org_id": org_id,
            "target_tier": spec.tier,
            "price_label": spec.price_label,
            "message": (
                "Billing integration is intentionally stubbed in local/offline mode. "
                "No external payment API calls were made."
            ),
        }
