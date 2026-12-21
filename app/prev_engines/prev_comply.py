from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Dict, List, Optional


DISCLAIMER = (
    "Documentation & audit-readiness assistant only — not legal advice. "
    "Verify statutory filings and local circulars with your authority or qualified advisor."
)

# Modular, versioned West Bengal rule cards (data-driven, not hardcoded in UI).
# Expand or bump `version` as real-world inspection feedback & new circulars arrive.
WB_RULE_CARDS: List[Dict[str, Any]] = [
    {
        "rule_id": "wb_ce_registration",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "Clinical Establishment (CE) License",
        "authority": "WB Dept. of Health & Family Welfare (WBCE Act, 2017)",
        "category": "licensing",
        "applies_if": {"performs_procedures": True},
        "renewal_lead_days": 90,
        "effective_from": "2017-01-01",
        "source_ref": "WB Clinical Establishments (Registration, Regulation and Transparency) Act, 2017",
        "confidence_label": "verified_statute",
        "evidence_required": ["Active CE Certificate", "Conspicuous wall display photo"],
        "action_hint": "Keep certificate displayed in the waiting area and renew before expiry.",
    },
    {
        "rule_id": "wb_rate_display",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "Standardized Rate Display & Transparency Board",
        "authority": "WBCERC / WBCE Transparency Rules",
        "category": "transparency",
        "applies_if": {},
        "renewal_lead_days": 365,
        "effective_from": "2017-01-01",
        "source_ref": "WBCE Act Transparency Provisions",
        "confidence_label": "verified_statute",
        "evidence_required": ["Printed consultation & procedure rate card"],
        "action_hint": "Match displayed OPD consultation and procedure fees with patient receipts.",
    },
    {
        "rule_id": "wb_opd_emergency_log",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "OPD Register & Emergency Stabilization Note (Rule 25)",
        "authority": "WBCE Rules",
        "category": "records",
        "applies_if": {},
        "renewal_lead_days": 365,
        "effective_from": "2017-01-01",
        "source_ref": "WBCE Rules — Rule 25 Emergency Care Duty",
        "confidence_label": "verified_statute",
        "evidence_required": ["Systematic OPD tracking register", "First-aid/referral stabilization template"],
        "action_hint": "Document vitals and first-aid steps before transferring any emergency walk-in.",
    },
    {
        "rule_id": "wbmc_nmc_rx_format",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "WBMC / NMC Compliant Generic Prescription",
        "authority": "West Bengal Medical Council & NMC",
        "category": "prescribing",
        "applies_if": {},
        "renewal_lead_days": 365,
        "effective_from": "2023-08-01",
        "source_ref": "NMC Professional Conduct & Generic Prescribing Norms / WBMC",
        "confidence_label": "verified_statute",
        "evidence_required": ["WBMC Reg. No.", "Recognized degrees only", "ALL-CAPS generic drug names"],
        "action_hint": "Use ALL-CAPS INN generic names; log reason if prescribing narrow-therapeutic-index brand.",
    },
    {
        "rule_id": "wbpcb_bmw_auth",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "WBPCB Bio-Medical Waste (BMW) Authorization",
        "authority": "WBPCB (via Silpa Sathi / WBOCMMS)",
        "category": "environment",
        "applies_if": {"performs_procedures": True},
        "renewal_lead_days": 90,
        "effective_from": "2016-03-28",
        "source_ref": "BMW Management Rules, 2016 / WBOCMMS Form-II & Form-III",
        "confidence_label": "verified_statute",
        "evidence_required": ["Form-III Authorization", "Valid CBWTF pickup agreement"],
        "action_hint": "Apply for renewal 60–120 days before expiry and never store untreated waste >48 hours.",
    },
    {
        "rule_id": "wbpcb_bmw_form4",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "BMW Annual Return (Form-IV — Due June 30)",
        "authority": "WBPCB",
        "category": "environment",
        "applies_if": {"performs_procedures": True},
        "renewal_lead_days": 45,
        "effective_from": "2016-03-28",
        "source_ref": "BMW Management Rules, 2016 — Annual Report Form-IV",
        "confidence_label": "verified_statute",
        "evidence_required": ["Yearly Yellow/Red/White/Blue kg totals", "Submitted Form-IV acknowledgement"],
        "action_hint": "Log daily pickup weights so June 30 Form-IV submission takes one click.",
    },
    {
        "rule_id": "wb_trade_license",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "Municipal / KMC Trade License",
        "authority": "Local Municipality / KMC",
        "category": "civic",
        "applies_if": {},
        "renewal_lead_days": 45,
        "effective_from": "2017-01-01",
        "source_ref": "Local Municipal Enlistment Requirements",
        "confidence_label": "general_checklist",
        "evidence_required": ["Valid Certificate of Enlistment / Trade License"],
        "action_hint": "Verify annual municipal enlistment renewal alongside clinic lease.",
    },
    {
        "rule_id": "wb_pcpndt_imaging",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "PCPNDT Registration & Imaging Records",
        "authority": "District Appropriate Authority (Health)",
        "category": "imaging",
        "applies_if": {"has_imaging": True},
        "renewal_lead_days": 90,
        "effective_from": "1994-09-20",
        "source_ref": "PCPNDT Act & Rules",
        "confidence_label": "verified_statute",
        "evidence_required": ["PCPNDT Certificate", "Form-F logs (if USG)"],
        "action_hint": "Only enable if clinic operates USG/imaging equipment on-site.",
    },
    {
        "rule_id": "wb_h1_x_register",
        "version": "1.0",
        "jurisdiction": "IN-WB",
        "title": "Schedule H1 / X Dispense Register",
        "authority": "WB Drugs Control / MedLedger Rail",
        "category": "pharmacy",
        "applies_if": {"dispenses_h1_x": True},
        "renewal_lead_days": 365,
        "effective_from": "2014-03-01",
        "source_ref": "Drugs and Cosmetics Rules — Schedule H1/X",
        "confidence_label": "verified_statute",
        "evidence_required": ["PREV Desk H1/X CSV register export"],
        "action_hint": "Use PREV Desk's H1/X Register tab for tamper-evident dispense entries.",
    },
]

CONSENT_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "general_opd_procedure": {
        "template_id": "wb_consent_general_proc_v1",
        "version": "1.0",
        "title_en": "Informed Consent for Minor OPD Procedure",
        "title_bn": "ক্ষুদ্র ওপিডি পদ্ধতির জন্য অবহিত সম্মতিপত্র",
        "body_en": (
            "I confirm that the doctor has explained my diagnosis, the proposed procedure "
            "(such as injection, dressing, nebulization, or ECG), expected benefits, common risks, "
            "and available alternatives in a language I understand. I voluntarily consent to proceed."
        ),
        "body_bn": (
            "আমি নিশ্চিত করছি যে ডাক্তারবাবু আমার রোগ নির্ণয়, প্রস্তাবিত চিকিৎসা পদ্ধতি "
            "(যেমন ইঞ্জেকশন, ড্রেসিং, নেবুলাইজেশন বা ইসিজি), এর উপকারিতা, সম্ভাব্য ঝুঁকি এবং "
            "বিকল্প চিকিৎসা সম্পর্কে আমাকে বোধগম্য ভাষায় ব্যাখ্যা করেছেন। আমি স্বেচ্ছায় এই চিকিৎসায় সম্মতি দিচ্ছি।"
        ),
    },
    "dental_procedure": {
        "template_id": "wb_consent_dental_v1",
        "version": "1.0",
        "title_en": "Informed Consent for Dental Procedure",
        "title_bn": "দন্ত চিকিৎসার জন্য অবহিত সম্মতিপত্র",
        "body_en": (
            "I understand the dental procedure recommended, possible temporary discomfort, "
            "bleeding, swelling, or anesthetic reactions, and post-procedure care instructions. "
            "I have disclosed known allergies and current medications."
        ),
        "body_bn": (
            "আমি প্রস্তাবিত দন্ত চিকিৎসা, সম্ভাব্য সাময়িক অস্বস্তি, রক্তপাত, ফোলাভাব বা "
            "অ্যানেস্থেশিয়ার প্রতিক্রিয়া এবং চিকিৎসা-পরবর্তী যত্নের নির্দেশাবলী বুঝতে পেরেছি। "
            "আমি আমার জানা অ্যালার্জি ও চলমান ওষুধের তথ্য জানিয়েছি।"
        ),
    },
    "emergency_stabilization": {
        "template_id": "wb_consent_emergency_ref_v1",
        "version": "1.0",
        "title_en": "Emergency Stabilization & Referral Acknowledgement",
        "title_bn": "জরুরি প্রাথমিক স্থিতিশীলতা ও রেফারেল স্বীকৃতিপত্র",
        "body_en": (
            "I acknowledge that urgent first-aid stabilization was initiated at this clinic "
            "and transfer to a higher center has been advised for definitive emergency care."
        ),
        "body_bn": (
            "আমি স্বীকার করছি যে এই ক্লিনিকে জরুরি প্রাথমিক স্থিতিশীলতা প্রদান করা হয়েছে "
            "এবং উন্নত চিকিৎসার জন্য উচ্চতর হাসপাতালে স্থানান্তরের পরামর্শ দেওয়া হয়েছে।"
        ),
    },
}


@dataclass
class ClinicProfile:
    clinic_name: str = "WB Outpatient Clinic"
    district: str = "Kolkata"
    jurisdiction: str = "IN-WB"
    performs_procedures: bool = True
    has_imaging: bool = False
    dispenses_h1_x: bool = False
    multi_doctor: bool = False


@dataclass
class BMWLogEntry:
    log_date: str  # YYYY-MM-DD
    yellow_kg: float = 0.0
    red_kg: float = 0.0
    white_kg: float = 0.0
    blue_kg: float = 0.0
    storage_hours: float = 0.0
    cbwtf_receipt_ref: Optional[str] = None


@dataclass
class AuditEvent:
    seq: int
    timestamp_utc: str
    actor_id: str
    event_type: str
    rule_id: Optional[str]
    payload_sha256: str
    prev_hash: str
    event_hash: str


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_iso_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def list_rules(jurisdiction: str = "IN-WB") -> List[Dict[str, Any]]:
    return [r for r in WB_RULE_CARDS if r["jurisdiction"] == jurisdiction]


def rule_applies(rule: Dict[str, Any], profile: ClinicProfile) -> bool:
    conds = rule.get("applies_if") or {}
    for key, expected in conds.items():
        if getattr(profile, key, None) != expected:
            return False
    return True


def evaluate_readiness(
    profile: ClinicProfile,
    document_expiries: Optional[Dict[str, str]] = None,
    today: Optional[date] = None,
) -> Dict[str, Any]:
    """Compute Red/Amber/Green clinic readiness against applicable versioned WB rule cards."""
    ref_date = today or date.today()
    expiries = document_expiries or {}
    applicable = [r for r in list_rules(profile.jurisdiction) if rule_applies(r, profile)]

    items: List[Dict[str, Any]] = []
    score_sum = 0.0
    counts = {"green": 0, "amber": 0, "red": 0}

    for rule in applicable:
        rid = rule["rule_id"]
        raw_exp = expiries.get(rid)
        lead = int(rule.get("renewal_lead_days", 60))

        # Operational rules with 365-day cadence are tracked as acknowledged/present via date or "ok"
        if raw_exp and raw_exp.lower() in {"ok", "active", "yes", "true"}:
            status, days_left, note = "green", None, "Marked active / configured."
        elif raw_exp is None or raw_exp.strip() == "":
            status, days_left, note = "red", None, "Missing document or acknowledgement."
        else:
            exp_date = _parse_iso_date(raw_exp)
            if exp_date is None:
                status, days_left, note = "red", None, f"Invalid expiry date: {raw_exp}"
            else:
                days_left = (exp_date - ref_date).days
                if days_left < 0:
                    status, note = "red", f"Expired {abs(days_left)} day(s) ago."
                elif days_left <= lead:
                    status, note = "amber", f"Due in {days_left} day(s) (lead window: {lead}d)."
                else:
                    status, note = "green", f"Valid for {days_left} day(s)."

        counts[status] += 1
        score_sum += {"green": 1.0, "amber": 0.6, "red": 0.0}[status]

        items.append(
            {
                "rule_id": rid,
                "version": rule["version"],
                "title": rule["title"],
                "authority": rule["authority"],
                "category": rule["category"],
                "confidence_label": rule["confidence_label"],
                "status": status,
                "days_left": days_left,
                "expiry_input": raw_exp or None,
                "note": note,
                "action_hint": rule["action_hint"],
                "evidence_required": rule["evidence_required"],
            }
        )

    readiness_score = round((score_sum / len(applicable)) * 100) if applicable else 100
    overall = "red" if counts["red"] > 0 else ("amber" if counts["amber"] > 0 else "green")

    return {
        "clinic_name": profile.clinic_name,
        "district": profile.district,
        "jurisdiction": profile.jurisdiction,
        "evaluated_on": ref_date.isoformat(),
        "overall_status": overall,
        "readiness_score": readiness_score,
        "counts": counts,
        "applicable_count": len(applicable),
        "items": items,
        "disclaimer": DISCLAIMER,
    }


def summarize_bmw_logs(
    entries: List[BMWLogEntry],
    year: Optional[int] = None,
    cbwtf_agreement_expiry: Optional[str] = None,
    today: Optional[date] = None,
) -> Dict[str, Any]:
    """Aggregate Yellow/Red/White/Blue biomedical waste totals for WBPCB Form-IV (due June 30)."""
    ref_date = today or date.today()
    totals = {"yellow_kg": 0.0, "red_kg": 0.0, "white_kg": 0.0, "blue_kg": 0.0}
    flags: List[str] = []
    filtered_count = 0

    for entry in entries:
        if any(v < 0 for v in (entry.yellow_kg, entry.red_kg, entry.white_kg, entry.blue_kg, entry.storage_hours)):
            raise ValueError("BMW waste weights and storage hours must be non-negative.")
        d = _parse_iso_date(entry.log_date)
        if d is None:
            raise ValueError(f"Invalid log_date: {entry.log_date}")
        if year is not None and d.year != year:
            continue

        filtered_count += 1
        totals["yellow_kg"] += entry.yellow_kg
        totals["red_kg"] += entry.red_kg
        totals["white_kg"] += entry.white_kg
        totals["blue_kg"] += entry.blue_kg

        if entry.storage_hours > 48.0:
            flags.append(f"{entry.log_date}: Untreated waste stored {entry.storage_hours}h (>48h limit).")

    totals = {k: round(v, 3) for k, v in totals.items()}
    total_kg = round(sum(totals.values()), 3)

    cbwtf_status = "missing"
    if cbwtf_agreement_expiry:
        exp_d = _parse_iso_date(cbwtf_agreement_expiry)
        if exp_d is None:
            cbwtf_status = "invalid"
            flags.append(f"Invalid CBWTF agreement expiry: {cbwtf_agreement_expiry}")
        elif exp_d < ref_date:
            cbwtf_status = "expired"
            flags.append("CBWTF waste pickup agreement is expired.")
        elif (exp_d - ref_date).days <= 60:
            cbwtf_status = "expiring_soon"
            flags.append(f"CBWTF agreement expires in {(exp_d - ref_date).days} day(s).")
        else:
            cbwtf_status = "active"
    else:
        flags.append("No CBWTF agreement expiry recorded.")

    due_year = (year + 1) if year is not None else ref_date.year
    return {
        "rule_id": "wbpcb_bmw_form4",
        "rule_version": "1.0",
        "report_year": year or ref_date.year,
        "filing_deadline": f"{due_year}-06-30",
        "entry_count": filtered_count,
        "totals_kg": totals,
        "grand_total_kg": total_kg,
        "cbwtf_status": cbwtf_status,
        "flags": flags,
        "disclaimer": DISCLAIMER,
    }


def check_rx_compliance(
    doctor_name: str,
    wbmc_reg_no: str,
    degrees: str,
    medicines: List[Dict[str, str]],
    brand_exception_reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate & normalize an outpatient prescription against WBMC / NMC generic guidelines."""
    issues: List[str] = []
    normalized_rx: List[Dict[str, Any]] = []

    if not doctor_name.strip():
        issues.append("Missing registered doctor name.")
    if not wbmc_reg_no.strip():
        issues.append("Missing WBMC / State Medical Council registration number.")
    if not degrees.strip():
        issues.append("Missing recognized medical qualification/degrees.")

    for med in medicines:
        generic = (med.get("generic") or "").strip()
        brand = (med.get("brand") or "").strip()
        dose = (med.get("dose") or "").strip()
        duration = (med.get("duration") or "").strip()
        qty = (med.get("qty") or "").strip()

        if not generic and brand:
            if not (brand_exception_reason and brand_exception_reason.strip()):
                issues.append(
                    f"Brand-only entry '{brand}' lacks generic INN name or exception reason "
                    "(e.g., narrow therapeutic index / biosimilar)."
                )
        if not dose or not duration:
            issues.append(f"Medicine '{generic or brand or 'unknown'}' missing dosage or duration.")

        normalized_rx.append(
            {
                "generic_caps": generic.upper() if generic else None,
                "brand_optional": brand or None,
                "dose": dose,
                "duration": duration,
                "qty": qty or None,
            }
        )

    return {
        "rule_id": "wbmc_nmc_rx_format",
        "rule_version": "1.0",
        "compliant": len(issues) == 0,
        "doctor_header": {
            "name": doctor_name.strip(),
            "degrees": degrees.strip(),
            "wbmc_reg_no": wbmc_reg_no.strip(),
        },
        "normalized_rx": normalized_rx,
        "brand_exception_reason": (brand_exception_reason or "").strip() or None,
        "issues": issues,
        "disclaimer": DISCLAIMER,
    }


def get_consent_template(template_key: str = "general_opd_procedure") -> Dict[str, Any]:
    if template_key not in CONSENT_TEMPLATES:
        raise ValueError(f"Unknown consent template '{template_key}'. Options: {sorted(CONSENT_TEMPLATES)}")
    return dict(CONSENT_TEMPLATES[template_key])


def append_audit_event(
    chain: List[AuditEvent],
    actor_id: str,
    event_type: str,
    payload: Dict[str, Any],
    rule_id: Optional[str] = None,
    timestamp_utc: Optional[str] = None,
) -> AuditEvent:
    """Append a SHA-256 hash-chained tamper-evident event (no raw PHI required)."""
    prev_hash = chain[-1].event_hash if chain else "GENESIS"
    seq = (chain[-1].seq + 1) if chain else 1
    ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
    payload_sha = _sha256_hex(_canonical_json(payload))
    digest_input = _canonical_json(
        {
            "seq": seq,
            "timestamp_utc": ts,
            "actor_id": actor_id,
            "event_type": event_type,
            "rule_id": rule_id,
            "payload_sha256": payload_sha,
            "prev_hash": prev_hash,
        }
    )
    ev = AuditEvent(
        seq=seq,
        timestamp_utc=ts,
        actor_id=actor_id,
        event_type=event_type,
        rule_id=rule_id,
        payload_sha256=payload_sha,
        prev_hash=prev_hash,
        event_hash=_sha256_hex(digest_input),
    )
    chain.append(ev)
    return ev


def verify_audit_chain(chain: List[AuditEvent]) -> Dict[str, Any]:
    """Verify sequential integrity of an audit event chain."""
    expected_prev = "GENESIS"
    for idx, ev in enumerate(chain, start=1):
        if ev.seq != idx:
            return {"valid": False, "broken_at_seq": ev.seq, "reason": "sequence_gap"}
        if ev.prev_hash != expected_prev:
            return {"valid": False, "broken_at_seq": ev.seq, "reason": "prev_hash_mismatch"}
        recomputed = _sha256_hex(
            _canonical_json(
                {
                    "seq": ev.seq,
                    "timestamp_utc": ev.timestamp_utc,
                    "actor_id": ev.actor_id,
                    "event_type": ev.event_type,
                    "rule_id": ev.rule_id,
                    "payload_sha256": ev.payload_sha256,
                    "prev_hash": ev.prev_hash,
                }
            )
        )
        if ev.event_hash != recomputed:
            return {"valid": False, "broken_at_seq": ev.seq, "reason": "event_hash_tampered"}
        expected_prev = ev.event_hash
    return {"valid": True, "length": len(chain), "tip_hash": expected_prev}


def build_inspection_binder(
    profile: ClinicProfile,
    readiness: Dict[str, Any],
    bmw_summary: Optional[Dict[str, Any]] = None,
    audit_chain: Optional[List[AuditEvent]] = None,
) -> Dict[str, Any]:
    """Generate a single tamper-evident West Bengal inspection binder snapshot."""
    chain = audit_chain or []
    integrity = verify_audit_chain(chain)
    body = {
        "schema": "PREV-WB-Inspection-Binder-v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "clinic": asdict(profile),
        "readiness": {
            "overall_status": readiness["overall_status"],
            "readiness_score": readiness["readiness_score"],
            "counts": readiness["counts"],
            "items": readiness["items"],
        },
        "bmw_form4_summary": bmw_summary,
        "audit_integrity": integrity,
        "audit_event_count": len(chain),
        "raw_phi_stored": False,
        "disclaimer": DISCLAIMER,
    }
    binder_hash = _sha256_hex(_canonical_json(body))
    return {"binder_hash": binder_hash, "binder": body}


# --- Claim Triage / Pre-Auth Readiness (Counters OPD-vs-IPD Rejections) ---

CLAIM_TRIAGE_RULES: List[Dict[str, Any]] = [
    {
        "check_id": "diagnosis_code",
        "label": "Provisional / Final Diagnosis (ICD-10 or Clinical Term)",
        "weight": 20,
        "required_for": ["cashless_preauth", "reimbursement", "opd_to_ipd"],
        "hint": "State explicit diagnosis rather than vague symptoms (e.g., 'Acute Pyelonephritis', not just 'Fever').",
    },
    {
        "check_id": "symptom_duration",
        "label": "Symptom Onset & Duration Logged",
        "weight": 15,
        "required_for": ["cashless_preauth", "reimbursement", "opd_to_ipd"],
        "hint": "Include exact onset/duration to rule out undisclosed pre-existing condition disputes.",
    },
    {
        "check_id": "vitals_documented",
        "label": "Objective Vitals (BP, HR, SpO2, Temp)",
        "weight": 15,
        "required_for": ["cashless_preauth", "opd_to_ipd"],
        "hint": "Attach baseline vitals justifying clinical severity at presentation.",
    },
    {
        "check_id": "diagnostic_proof",
        "label": "Lab / Imaging Reports Attached",
        "weight": 20,
        "required_for": ["cashless_preauth", "reimbursement", "opd_to_ipd"],
        "hint": "Attach supporting CBC/CRP/imaging/ECG reports referenced in notes.",
    },
    {
        "check_id": "opd_failure_rationale",
        "label": "Why OPD Management Was Insufficient / Admission Rationale",
        "weight": 20,
        "required_for": ["opd_to_ipd", "cashless_preauth"],
        "hint": "Explicitly note IV requirement, hemodynamic instability, persistent vomiting, or failed oral therapy.",
    },
    {
        "check_id": "signed_consent_attached",
        "label": "Signed Patient / Attendant Consent",
        "weight": 10,
        "required_for": ["cashless_preauth", "reimbursement", "opd_to_ipd"],
        "hint": "Attach signed English/Bengali informed consent sheet for procedures or admission.",
    },
]


def check_claim_readiness(
    claim_type: str = "opd_to_ipd",
    evidence_flags: Optional[Dict[str, bool]] = None,
    clinical_note: str = "",
) -> Dict[str, Any]:
    """Score a pre-auth or reimbursement packet before submission to reduce insurer rejections."""
    if claim_type not in {"cashless_preauth", "reimbursement", "opd_to_ipd"}:
        raise ValueError("claim_type must be one of: cashless_preauth, reimbursement, opd_to_ipd.")

    flags = evidence_flags or {}
    applicable = [r for r in CLAIM_TRIAGE_RULES if claim_type in r["required_for"]]
    note_lower = clinical_note.lower()

    # Conservative keyword auto-hints (reject negated phrases like "no bp" / "bp not done")
    def _has_positive_term(patterns: tuple[str, ...]) -> bool:
        for pat in patterns:
            idx = note_lower.find(pat)
            if idx != -1:
                window = note_lower[max(0, idx - 12): idx + len(pat) + 12]
                if any(neg in window for neg in ("no ", "not ", "denied", "pending", "missing", "without ")):
                    continue
                return True
        return False

    auto_hints = {
        "vitals_documented": _has_positive_term(("bp ", "bp:", "spo2", "hr ", "temp ", "pulse ")),
        "opd_failure_rationale": _has_positive_term(("iv ", "intravenous", "failed oral", "unable to tolerate", "hemodynamically unstable")),
        "symptom_duration": _has_positive_term(("days", "day ", "hours", "since ", "onset")),
    }

    earned = 0
    total_weight = sum(r["weight"] for r in applicable)
    missing: List[Dict[str, Any]] = []
    passed: List[str] = []

    for rule in applicable:
        cid = rule["check_id"]
        present = bool(flags.get(cid)) or bool(auto_hints.get(cid, False))
        if present:
            earned += rule["weight"]
            passed.append(cid)
        else:
            missing.append(
                {
                    "check_id": cid,
                    "label": rule["label"],
                    "weight": rule["weight"],
                    "hint": rule["hint"],
                }
            )

    score = round((earned / total_weight) * 100) if total_weight else 100
    risk_band = "low" if score >= 85 else ("medium" if score >= 60 else "high")
    return {
        "claim_type": claim_type,
        "readiness_score": score,
        "rejection_risk": risk_band,
        "passed_checks": passed,
        "missing_checks": missing,
        "recommended_action": (
            "Ready to submit with MedLedger Claim Defense Packet."
            if risk_band == "low"
            else "Resolve missing proof items before submission to avoid query/rejection delays."
        ),
        "disclaimer": DISCLAIMER,
    }
