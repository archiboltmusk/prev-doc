from dataclasses import dataclass
from datetime import date, timedelta
from typing import List
from app.database import CredentialVault, DoctorProfile, ProcedureLog


@dataclass
class ScoreBreakdown:
    total_score: int
    tier: str
    emergency_pct: int
    procedural_pct: int
    compliance_pct: int
    academic_pct: int
    next_action: str
    unlocked_perks: List[str]


def compute_skillwise_score(
    doctor: DoctorProfile,
    credentials: List[CredentialVault],
    procedures: List[ProcedureLog],
    today: date | None = None,
) -> ScoreBreakdown:
    today = today or date.today()
    active_creds = [
        c for c in credentials
        if c.verified and (c.expires_on is None or c.expires_on >= today)
    ]

    # 1. Emergency & Resuscitation (30% -> max 270 pts)
    emergency_titles = {c.title.upper() for c in active_creds if c.category == "emergency"}
    emergency_raw = 0
    if any("BLS" in t for t in emergency_titles):
        emergency_raw += 35
    if any("ACLS" in t for t in emergency_titles):
        emergency_raw += 35
    if any("ATLS" in t or "PALS" in t for t in emergency_titles):
        emergency_raw += 30
    emergency_pct = min(100, emergency_raw)

    # 2. Procedural Competence (30% -> max 270 pts, rolling 24 months)
    cutoff = today - timedelta(days=730)
    verified_cases = sum(
        p.case_count for p in procedures
        if p.qr_verified and p.logged_on >= cutoff
    )
    procedural_pct = min(100, int((verified_cases / 60) * 100))

    # 3. Compliance & CME (20% -> max 180 pts)
    compliance_raw = 50 if doctor.nmr_verified else 0
    cme_score = min(50, int((doctor.cme_hours_annual / 20.0) * 50))
    compliance_pct = min(100, compliance_raw + cme_score)

    # 4. Academic & Research (20% -> max 180 pts)
    academic_degrees = sum(1 for c in active_creds if c.category == "degree")
    academic_raw = min(40, academic_degrees * 20) + min(60, doctor.pubmed_count * 20)
    academic_pct = min(100, academic_raw)

    total_score = round(
        (emergency_pct * 2.7)
        + (procedural_pct * 2.7)
        + (compliance_pct * 1.8)
        + (academic_pct * 1.8)
    )

    if not doctor.nmr_verified and total_score < 420:
        tier = "Unverified"
        perks = ["Verify NMR/HPR ID to unlock club perks"]
    elif total_score >= 800:
        tier = "PREV Tier"
        perks = [
            "Priority ICU/ER Locum Shifts (+20% Rate)",
            "35% Off Professional Indemnity Insurance",
            "Zero-Fee Clinic Equipment Credit Line",
            "Full 44ADA Tax Shield + Gap-to-CME Concierge",
        ]
    elif total_score >= 650:
        tier = "Consultant Tier"
        perks = [
            "MedAlerts Fellowship & Bond ROI Feed",
            "20% Off Indemnity & Family Health Panels",
            "Verified Locum Shift Access + Escrow Pay",
        ]
    else:
        tier = "Resident Tier"
        perks = [
            "OCR Certificate Vault + Expiry Alerts",
            "MedAlerts MO Vacancy & Exam Radar",
            "Subsidized BLS/ACLS & CME Workshops",
        ]

    # Next-best-action recommendation
    if not doctor.nmr_verified:
        next_action = "Sync your NMR / HPR ID to unlock +90 compliance points."
    elif emergency_pct < 70:
        next_action = "Add valid BLS + ACLS cards to jump +95 to +189 points."
    elif doctor.cme_hours_annual < 20:
        gap = max(1, int(20 - doctor.cme_hours_annual))
        next_action = f"Complete {gap} CME hours via Gap-to-CME to max out Compliance."
    elif procedural_pct < 85:
        needed = max(1, 50 - verified_cases)
        next_action = f"Get {needed} more QR-signed procedures to reach Top 10%."
    else:
        next_action = "All tracks strong — keep renewals active to hold PREV Tier."

    return ScoreBreakdown(
        total_score=total_score,
        tier=tier,
        emergency_pct=emergency_pct,
        procedural_pct=procedural_pct,
        compliance_pct=compliance_pct,
        academic_pct=academic_pct,
        next_action=next_action,
        unlocked_perks=perks,
    )
