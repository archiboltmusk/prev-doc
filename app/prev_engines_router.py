from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .database import (
    BMWLogRecord,
    ClinicComplianceProfile,
    ComplianceAuditEntry,
    ComplianceDocument,
    SessionLocal,
)

router = APIRouter(prefix="/api/prev", tags=["PREV Engines"])

_MEDICAL_ROOT = Path(__file__).resolve().parent.parent.parent
_VENDORED_ROOT = Path(__file__).resolve().parent / "prev_engines"
_VAULT_ROOT = Path(__file__).resolve().parent.parent / "compliance_vault"
_MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB limit per certificate
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{2,64}$")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _sanitize_clinic_id(clinic_id: str) -> str:
    cid = clinic_id.strip()
    if not _SAFE_ID_RE.match(cid):
        raise HTTPException(
            status_code=422,
            detail="Invalid clinic_id (use 2-64 letters, digits, underscores, or hyphens).",
        )
    return cid


def _sanitize_filename(name: str) -> str:
    base = Path(name).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return (cleaned or "document.bin")[:120]


_ALLOWED_CONTENT_TYPES = {
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/heic",
}


def _require_comply_auth(
    x_prev_api_key: Optional[str] = Header(default=None),
    x_actor_id: Optional[str] = Header(default=None),
    x_actor_role: Optional[str] = Header(default=None),
) -> Dict[str, str]:
    api_key = x_prev_api_key if isinstance(x_prev_api_key, str) else None
    actor_id = x_actor_id if isinstance(x_actor_id, str) and x_actor_id.strip() else "desk_operator"
    actor_role = x_actor_role if isinstance(x_actor_role, str) and x_actor_role.strip() else "admin"

    configured = os.getenv("PREV_COMPLY_API_KEY")
    env_mode = os.getenv("PREV_ENV", os.getenv("ENV", "")).lower()
    if not configured:
        if env_mode == "production":
            raise HTTPException(
                status_code=503,
                detail="PREV_COMPLY_API_KEY must be configured in production.",
            )
    else:
        if not api_key or not hmac.compare_digest(api_key, configured):
            raise HTTPException(status_code=401, detail="Invalid or missing X-PREV-API-Key header.")
    return {
        "actor_id": actor_id.strip()[:80],
        "actor_role": actor_role.strip()[:32],
    }


def _load_audit_chain(db: Session, mod, clinic_id: str):
    rows = (
        db.query(ComplianceAuditEntry)
        .filter(ComplianceAuditEntry.clinic_id == clinic_id)
        .order_by(ComplianceAuditEntry.seq.asc())
        .all()
    )
    return [
        mod.AuditEvent(
            seq=r.seq,
            timestamp_utc=r.timestamp_utc,
            actor_id=r.actor_id,
            event_type=r.event_type,
            rule_id=r.rule_id,
            payload_sha256=r.payload_sha256,
            prev_hash=r.prev_hash,
            event_hash=r.event_hash,
        )
        for r in rows
    ]


def _append_persisted_audit(
    db: Session,
    mod,
    clinic_id: str,
    actor_id: str,
    event_type: str,
    payload: Dict[str, Any],
    rule_id: Optional[str] = None,
):
    chain = _load_audit_chain(db, mod, clinic_id)
    ev = mod.append_audit_event(
        chain,
        actor_id=actor_id,
        event_type=event_type,
        payload=payload,
        rule_id=rule_id,
    )
    row = ComplianceAuditEntry(
        clinic_id=clinic_id,
        seq=ev.seq,
        timestamp_utc=ev.timestamp_utc,
        actor_id=ev.actor_id,
        event_type=ev.event_type,
        rule_id=ev.rule_id,
        payload_sha256=ev.payload_sha256,
        prev_hash=ev.prev_hash,
        event_hash=ev.event_hash,
    )
    db.add(row)
    return ev


def _resolve_engine_path(repo_dir: str, module_file: str) -> Optional[Path]:
    sibling = _MEDICAL_ROOT / repo_dir / module_file
    if sibling.is_file():
        return sibling
    vendored = _VENDORED_ROOT / module_file
    if vendored.is_file():
        return vendored
    return None


def _load_sibling(repo_dir: str, module_file: str):
    path = _resolve_engine_path(repo_dir, module_file)
    if path is None:
        return None
    mod_name = f"prev_sibling_{repo_dir.replace('-', '_')}"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _require_sibling(repo_dir: str, module_file: str):
    mod = _load_sibling(repo_dir, module_file)
    if mod is None:
        raise HTTPException(
            status_code=503,
            detail=f"Sibling module {repo_dir}/{module_file} not found on this host.",
        )
    return mod


class PodEvaluateIn(BaseModel):
    pod_id: str = Field(default="POD-PRL-01", max_length=32)
    systolic_bp: Optional[int] = Field(default=None, ge=40, le=300)
    diastolic_bp: Optional[int] = Field(default=None, ge=20, le=200)
    heart_rate_bpm: Optional[int] = Field(default=None, ge=20, le=260)
    spo2_percent: Optional[float] = Field(default=None, ge=50.0, le=100.0)
    height_cm: Optional[float] = Field(default=None, gt=30.0, le=260.0)
    weight_kg: Optional[float] = Field(default=None, gt=2.0, le=400.0)
    waist_cm: Optional[float] = Field(default=None, gt=20.0, le=250.0)
    glucose_mg_dl: Optional[float] = Field(default=None, ge=20.0, le=1000.0)
    fasting: bool = True


class LabParseIn(BaseModel):
    text: str = Field(min_length=1, max_length=50_000)


class RxReviewIn(BaseModel):
    meds: List[str] = Field(min_length=1, max_length=50)
    egfr: Optional[float] = Field(default=None, gt=0.0, le=200.0)
    creatinine_mg_dl: Optional[float] = Field(default=None, gt=0.0, le=30.0)
    age: Optional[int] = Field(default=None, gt=0, le=120)
    sex: Optional[str] = Field(default=None, max_length=16)


class ScreeningsIn(BaseModel):
    age: int = Field(ge=0, le=120)
    last_logged_days: Dict[str, int] = Field(default_factory=dict)
    has_diabetes_risk: bool = False


class AdvisoryIn(BaseModel):
    temp_c: float = Field(ge=-20.0, le=60.0)
    humidity_pct: float = Field(ge=0.0, le=100.0)
    aqi: int = Field(ge=0, le=2000)
    monsoon_season: bool = False
    city: str = Field(default="Purulia", max_length=64)


class CMECreditIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    hours: float = Field(ge=0.0, le=200.0)
    category: str = Field(default="General", max_length=40)


class CMESummaryIn(BaseModel):
    credits: List[CMECreditIn] = Field(max_length=200)
    required_hours: float = Field(default=30.0, gt=0.0, le=500.0)


class ClinicProfileIn(BaseModel):
    clinic_name: str = Field(default="WB Outpatient Clinic", max_length=120)
    district: str = Field(default="Kolkata", max_length=64)
    jurisdiction: str = Field(default="IN-WB", max_length=16)
    performs_procedures: bool = True
    has_imaging: bool = False
    dispenses_h1_x: bool = False
    multi_doctor: bool = False


class ComplyReadinessIn(BaseModel):
    profile: ClinicProfileIn = Field(default_factory=ClinicProfileIn)
    document_expiries: Dict[str, str] = Field(default_factory=dict)


class BMWLogEntryIn(BaseModel):
    log_date: str = Field(..., min_length=10, max_length=10)
    yellow_kg: float = Field(default=0.0, ge=0.0)
    red_kg: float = Field(default=0.0, ge=0.0)
    white_kg: float = Field(default=0.0, ge=0.0)
    blue_kg: float = Field(default=0.0, ge=0.0)
    storage_hours: float = Field(default=0.0, ge=0.0)
    cbwtf_receipt_ref: Optional[str] = Field(default=None, max_length=64)


class ComplyBMWIn(BaseModel):
    entries: List[BMWLogEntryIn] = Field(default_factory=list, max_length=1000)
    year: Optional[int] = Field(default=None, ge=2020, le=2100)
    cbwtf_agreement_expiry: Optional[str] = Field(default=None, max_length=16)


class ComplyRxCheckIn(BaseModel):
    doctor_name: str = Field(default="", max_length=120)
    wbmc_reg_no: str = Field(default="", max_length=64)
    degrees: str = Field(default="", max_length=120)
    medicines: List[Dict[str, str]] = Field(default_factory=list, max_length=100)
    brand_exception_reason: Optional[str] = Field(default=None, max_length=200)


class ComplyBinderIn(BaseModel):
    profile: ClinicProfileIn = Field(default_factory=ClinicProfileIn)
    document_expiries: Dict[str, str] = Field(default_factory=dict)
    bmw_entries: List[BMWLogEntryIn] = Field(default_factory=list, max_length=1000)
    bmw_year: Optional[int] = Field(default=None, ge=2020, le=2100)
    cbwtf_agreement_expiry: Optional[str] = Field(default=None, max_length=16)


class ComplyConsentIn(BaseModel):
    template_key: str = Field(default="general_opd_procedure", max_length=64)


class ComplyClinicSaveIn(BaseModel):
    profile: ClinicProfileIn = Field(default_factory=ClinicProfileIn)
    document_expiries: Dict[str, str] = Field(default_factory=dict)
    cbwtf_agreement_expiry: Optional[str] = Field(default=None, max_length=16)


class ComplyDocumentUploadIn(BaseModel):
    rule_id: str = Field(..., min_length=2, max_length=64)
    filename: str = Field(..., min_length=1, max_length=180)
    content_type: str = Field(default="application/pdf", max_length=80)
    content_b64: str = Field(..., min_length=4)


class ComplyClaimTriageIn(BaseModel):
    claim_type: str = Field(default="opd_to_ipd", max_length=32)
    evidence_flags: Dict[str, bool] = Field(default_factory=dict)
    clinical_note: str = Field(default="", max_length=8000)


class RehabCheckInIn(BaseModel):
    protocol_id: str = Field(default="shin_splints", max_length=48)
    current_phase: int = Field(default=1, ge=1, le=4)
    pain_during: int = Field(default=2, ge=0, le=10)
    pain_next_morning: int = Field(default=2, ge=0, le=10)
    stiffness_worse_24h: bool = False
    red_flags_present: List[str] = Field(default_factory=list, max_length=10)
    completed_sessions_in_phase: int = Field(default=0, ge=0, le=100)


class HomeMealItemIn(BaseModel):
    food_id: str = Field(..., min_length=1, max_length=48)
    servings: float = Field(default=1.0, ge=0.0, le=20.0)


class HomeMealSummaryIn(BaseModel):
    items: List[HomeMealItemIn] = Field(default_factory=list, max_length=50)
    target_protein_g: float = Field(default=90.0, ge=0.0, le=400.0)
    veg_only: bool = False


@router.get("/status")
def prev_engines_status():
    return {
        "prev_pod": _resolve_engine_path("prev-pod", "pod_engine.py") is not None,
        "prev_lab": _resolve_engine_path("prev-lab", "prev_lab.py") is not None,
        "prev_rx": _resolve_engine_path("prev-rx", "prev_rx.py") is not None,
        "prev_care": _resolve_engine_path("prev-care", "prev_care.py") is not None,
        "prev_cme": _resolve_engine_path("prev-cme", "prev_cme.py") is not None,
        "prev_comply": _resolve_engine_path("prev-comply", "prev_comply.py") is not None,
        "prev_rehab": _resolve_engine_path("prev-rehab", "prev_rehab.py") is not None,
        "raw_phi_stored": False,
    }


@router.post("/pod/evaluate")
def prev_pod_evaluate(payload: PodEvaluateIn):
    mod = _require_sibling("prev-pod", "pod_engine.py")
    try:
        data = mod.PodVitalsInput(
            systolic_bp=payload.systolic_bp,
            diastolic_bp=payload.diastolic_bp,
            heart_rate_bpm=payload.heart_rate_bpm,
            spo2_percent=payload.spo2_percent,
            height_cm=payload.height_cm,
            weight_kg=payload.weight_kg,
            waist_cm=payload.waist_cm,
            glucose_mg_dl=payload.glucose_mg_dl,
            fasting=payload.fasting,
        )
        summary = mod.evaluate_pod_session(data, pod_id=payload.pod_id)
        return {
            "summary": summary,
            "handoff": mod.build_handoff_token(summary),
            "fhir_bundle": mod.to_fhir_bundle(summary),
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/lab/parse")
def prev_lab_parse(payload: LabParseIn):
    mod = _require_sibling("prev-lab", "prev_lab.py")
    markers = mod.parse_lab_text(payload.text)
    values = {m.name: m.value for m in markers}
    return {
        "markers": [m.__dict__ for m in markers],
        "ratios": mod.cardiometabolic_ratios(values),
        "fhir_bundle": mod.to_fhir_bundle(markers),
    }


@router.post("/rx/review")
def prev_rx_review(payload: RxReviewIn):
    mod = _require_sibling("prev-rx", "prev_rx.py")
    try:
        egfr = payload.egfr
        if egfr is None and payload.creatinine_mg_dl and payload.age and payload.sex:
            egfr = mod.egfr_ckd_epi_2021(payload.creatinine_mg_dl, payload.age, payload.sex)
        result = mod.review_prescription(payload.meds, egfr=egfr)
        result["egfr_used"] = egfr
        return result
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/care/screenings")
def prev_care_screenings(payload: ScreeningsIn):
    mod = _require_sibling("prev-care", "prev_care.py")
    return {
        "screenings": mod.evaluate_screenings(
            age=payload.age,
            last_logged_days=payload.last_logged_days,
            has_diabetes_risk=payload.has_diabetes_risk,
        )
    }


@router.post("/care/advisory")
def prev_care_advisory(payload: AdvisoryIn):
    mod = _require_sibling("prev-care", "prev_care.py")
    return mod.local_advisory(
        temp_c=payload.temp_c,
        humidity_pct=payload.humidity_pct,
        aqi=payload.aqi,
        monsoon_season=payload.monsoon_season,
        city=payload.city,
    )


@router.post("/cme/summary")
def prev_cme_summary(payload: CMESummaryIn):
    mod = _require_sibling("prev-cme", "prev_cme.py")
    items = [mod.CMECredit(title=c.title, hours=c.hours, category=c.category) for c in payload.credits]
    return mod.summarize_cme(items, required_hours=payload.required_hours)


@router.get("/comply/rules")
def prev_comply_rules(jurisdiction: str = "IN-WB"):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    return {"jurisdiction": jurisdiction, "rules": mod.list_rules(jurisdiction), "disclaimer": mod.DISCLAIMER}


@router.post("/comply/readiness")
def prev_comply_readiness(payload: ComplyReadinessIn):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    profile = mod.ClinicProfile(**payload.profile.model_dump())
    return mod.evaluate_readiness(profile, document_expiries=payload.document_expiries)


@router.post("/comply/bmw/form4")
def prev_comply_bmw_form4(payload: ComplyBMWIn):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    try:
        entries = [mod.BMWLogEntry(**e.model_dump()) for e in payload.entries]
        return mod.summarize_bmw_logs(
            entries,
            year=payload.year,
            cbwtf_agreement_expiry=payload.cbwtf_agreement_expiry,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/comply/rx/check")
def prev_comply_rx_check(payload: ComplyRxCheckIn):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    return mod.check_rx_compliance(
        doctor_name=payload.doctor_name,
        wbmc_reg_no=payload.wbmc_reg_no,
        degrees=payload.degrees,
        medicines=payload.medicines,
        brand_exception_reason=payload.brand_exception_reason,
    )


@router.post("/comply/consent")
def prev_comply_consent(payload: ComplyConsentIn):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    try:
        return mod.get_consent_template(payload.template_key)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/comply/claim-triage")
def prev_comply_claim_triage(payload: ComplyClaimTriageIn):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    try:
        return mod.check_claim_readiness(
            claim_type=payload.claim_type,
            evidence_flags=payload.evidence_flags,
            clinical_note=payload.clinical_note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/comply/binder")
def prev_comply_binder(payload: ComplyBinderIn):
    mod = _require_sibling("prev-comply", "prev_comply.py")
    try:
        profile = mod.ClinicProfile(**payload.profile.model_dump())
        readiness = mod.evaluate_readiness(profile, document_expiries=payload.document_expiries)
        bmw_summary = None
        if payload.bmw_entries or payload.cbwtf_agreement_expiry:
            entries = [mod.BMWLogEntry(**e.model_dump()) for e in payload.bmw_entries]
            bmw_summary = mod.summarize_bmw_logs(
                entries,
                year=payload.bmw_year,
                cbwtf_agreement_expiry=payload.cbwtf_agreement_expiry,
            )
        chain = []
        mod.append_audit_event(chain, "desk_operator", "readiness_evaluated", {"score": readiness["readiness_score"]})
        if bmw_summary is not None:
            mod.append_audit_event(
                chain,
                "desk_operator",
                "bmw_form4_summarized",
                {"grand_total_kg": bmw_summary["grand_total_kg"]},
                rule_id="wbpcb_bmw_form4",
            )
        return mod.build_inspection_binder(profile, readiness, bmw_summary=bmw_summary, audit_chain=chain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# --- Persistent Multi-Clinic Compliance Endpoints (DB + File Vault + Audit Chain) ---


@router.get("/comply/clinics/{clinic_id}/profile")
def prev_comply_get_clinic_profile(
    clinic_id: str,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    row = db.query(ClinicComplianceProfile).filter(ClinicComplianceProfile.clinic_id == cid).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Clinic profile '{cid}' not found.")
    return {
        "clinic_id": row.clinic_id,
        "profile": {
            "clinic_name": row.clinic_name,
            "district": row.district,
            "jurisdiction": row.jurisdiction,
            "performs_procedures": row.performs_procedures,
            "has_imaging": row.has_imaging,
            "dispenses_h1_x": row.dispenses_h1_x,
            "multi_doctor": row.multi_doctor,
        },
        "document_expiries": json.loads(row.document_expiries_json or "{}"),
        "cbwtf_agreement_expiry": row.cbwtf_agreement_expiry,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


@router.put("/comply/clinics/{clinic_id}/profile")
def prev_comply_save_clinic_profile(
    clinic_id: str,
    payload: ComplyClinicSaveIn,
    db: Session = Depends(get_db),
    actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    mod = _require_sibling("prev-comply", "prev_comply.py")
    row = db.query(ClinicComplianceProfile).filter(ClinicComplianceProfile.clinic_id == cid).first()
    if not row:
        row = ClinicComplianceProfile(clinic_id=cid)
        db.add(row)
    p = payload.profile
    row.clinic_name = p.clinic_name
    row.district = p.district
    row.jurisdiction = p.jurisdiction
    row.performs_procedures = p.performs_procedures
    row.has_imaging = p.has_imaging
    row.dispenses_h1_x = p.dispenses_h1_x
    row.multi_doctor = p.multi_doctor
    row.document_expiries_json = json.dumps(payload.document_expiries, sort_keys=True)
    row.cbwtf_agreement_expiry = payload.cbwtf_agreement_expiry

    _append_persisted_audit(
        db,
        mod,
        cid,
        actor_id=actor["actor_id"],
        event_type="profile_saved",
        payload={"clinic_name": p.clinic_name, "district": p.district, "expiries": payload.document_expiries},
    )
    db.commit()
    profile_obj = mod.ClinicProfile(**p.model_dump())
    readiness = mod.evaluate_readiness(profile_obj, document_expiries=payload.document_expiries)
    return {"clinic_id": cid, "saved": True, "readiness": readiness}


@router.get("/comply/clinics/{clinic_id}/bmw")
def prev_comply_list_bmw(
    clinic_id: str,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    rows = (
        db.query(BMWLogRecord)
        .filter(BMWLogRecord.clinic_id == cid)
        .order_by(BMWLogRecord.log_date.desc(), BMWLogRecord.id.desc())
        .limit(1000)
        .all()
    )
    return {
        "clinic_id": cid,
        "entries": [
            {
                "id": r.id,
                "log_date": r.log_date,
                "yellow_kg": r.yellow_kg,
                "red_kg": r.red_kg,
                "white_kg": r.white_kg,
                "blue_kg": r.blue_kg,
                "storage_hours": r.storage_hours,
                "cbwtf_receipt_ref": r.cbwtf_receipt_ref,
                "actor_id": r.actor_id,
            }
            for r in rows
        ],
    }


@router.post("/comply/clinics/{clinic_id}/bmw")
def prev_comply_add_bmw(
    clinic_id: str,
    entry: BMWLogEntryIn,
    db: Session = Depends(get_db),
    actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    mod = _require_sibling("prev-comply", "prev_comply.py")
    if mod._parse_iso_date(entry.log_date) is None:
        raise HTTPException(status_code=422, detail=f"Invalid log_date '{entry.log_date}'. Use YYYY-MM-DD.")
    row = BMWLogRecord(
        clinic_id=cid,
        log_date=entry.log_date,
        yellow_kg=entry.yellow_kg,
        red_kg=entry.red_kg,
        white_kg=entry.white_kg,
        blue_kg=entry.blue_kg,
        storage_hours=entry.storage_hours,
        cbwtf_receipt_ref=entry.cbwtf_receipt_ref,
        actor_id=actor["actor_id"],
    )
    db.add(row)
    ev = _append_persisted_audit(
        db,
        mod,
        cid,
        actor_id=actor["actor_id"],
        event_type="bmw_logged",
        rule_id="wbpcb_bmw_form4",
        payload=entry.model_dump(),
    )
    db.commit()
    db.refresh(row)
    return {"id": row.id, "clinic_id": cid, "audit_event_hash": ev.event_hash}


@router.get("/comply/clinics/{clinic_id}/bmw/form4")
def prev_comply_persisted_form4(
    clinic_id: str,
    year: Optional[int] = None,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    mod = _require_sibling("prev-comply", "prev_comply.py")
    profile_row = db.query(ClinicComplianceProfile).filter(ClinicComplianceProfile.clinic_id == cid).first()
    rows = db.query(BMWLogRecord).filter(BMWLogRecord.clinic_id == cid).all()
    entries = [
        mod.BMWLogEntry(
            log_date=r.log_date,
            yellow_kg=r.yellow_kg,
            red_kg=r.red_kg,
            white_kg=r.white_kg,
            blue_kg=r.blue_kg,
            storage_hours=r.storage_hours,
            cbwtf_receipt_ref=r.cbwtf_receipt_ref,
        )
        for r in rows
    ]
    return mod.summarize_bmw_logs(
        entries,
        year=year,
        cbwtf_agreement_expiry=profile_row.cbwtf_agreement_expiry if profile_row else None,
    )


@router.post("/comply/clinics/{clinic_id}/documents")
def prev_comply_upload_document(
    clinic_id: str,
    payload: ComplyDocumentUploadIn,
    db: Session = Depends(get_db),
    actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    if not _SAFE_ID_RE.match(payload.rule_id.strip()):
        raise HTTPException(status_code=422, detail="Invalid rule_id format.")
    if payload.content_type not in _ALLOWED_CONTENT_TYPES:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported content_type '{payload.content_type}'. Allowed: PDF or images.",
        )
    mod = _require_sibling("prev-comply", "prev_comply.py")
    try:
        raw_bytes = base64.b64decode(payload.content_b64, validate=True)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid base64 content.")
    if len(raw_bytes) == 0:
        raise HTTPException(status_code=422, detail="Uploaded document cannot be empty.")
    if len(raw_bytes) > _MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Document exceeds 5 MB limit.")

    digest = hashlib.sha256(raw_bytes).hexdigest()
    safe_name = _sanitize_filename(payload.filename)
    clinic_dir = (_VAULT_ROOT / cid).resolve()
    clinic_dir.mkdir(parents=True, exist_ok=True)
    target = (clinic_dir / f"{digest[:16]}_{safe_name}").resolve()
    if clinic_dir not in target.parents:
        raise HTTPException(status_code=400, detail="Invalid storage path.")
    target.write_bytes(raw_bytes)

    doc = ComplianceDocument(
        clinic_id=cid,
        rule_id=payload.rule_id,
        filename=safe_name,
        content_type=payload.content_type,
        sha256=digest,
        size_bytes=len(raw_bytes),
        stored_path=str(target),
        uploaded_by=actor["actor_id"],
    )
    db.add(doc)
    ev = _append_persisted_audit(
        db,
        mod,
        cid,
        actor_id=actor["actor_id"],
        event_type="document_uploaded",
        rule_id=payload.rule_id,
        payload={"filename": safe_name, "sha256": digest, "size_bytes": len(raw_bytes)},
    )
    db.commit()
    db.refresh(doc)
    return {
        "id": doc.id,
        "clinic_id": cid,
        "rule_id": doc.rule_id,
        "filename": doc.filename,
        "sha256": doc.sha256,
        "size_bytes": doc.size_bytes,
        "audit_event_hash": ev.event_hash,
    }


@router.get("/comply/clinics/{clinic_id}/documents")
def prev_comply_list_documents(
    clinic_id: str,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    rows = (
        db.query(ComplianceDocument)
        .filter(ComplianceDocument.clinic_id == cid)
        .order_by(ComplianceDocument.uploaded_at.desc())
        .all()
    )
    return {
        "clinic_id": cid,
        "documents": [
            {
                "id": r.id,
                "rule_id": r.rule_id,
                "filename": r.filename,
                "content_type": r.content_type,
                "sha256": r.sha256,
                "size_bytes": r.size_bytes,
                "uploaded_by": r.uploaded_by,
                "uploaded_at": r.uploaded_at.isoformat() if r.uploaded_at else None,
            }
            for r in rows
        ],
    }


@router.get("/comply/clinics/{clinic_id}/documents/{doc_id}")
def prev_comply_download_document(
    clinic_id: str,
    doc_id: int,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    doc = (
        db.query(ComplianceDocument)
        .filter(ComplianceDocument.id == doc_id, ComplianceDocument.clinic_id == cid)
        .first()
    )
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found.")
    clinic_dir = (_VAULT_ROOT / cid).resolve()
    target = Path(doc.stored_path).resolve()
    if clinic_dir not in target.parents or not target.is_file():
        raise HTTPException(status_code=404, detail="Stored file unavailable.")
    return FileResponse(target, media_type=doc.content_type, filename=doc.filename)


@router.get("/comply/clinics/{clinic_id}/audit")
def prev_comply_get_audit(
    clinic_id: str,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    mod = _require_sibling("prev-comply", "prev_comply.py")
    chain = _load_audit_chain(db, mod, cid)
    integrity = mod.verify_audit_chain(chain)
    return {
        "clinic_id": cid,
        "integrity": integrity,
        "events": [
            {
                "seq": ev.seq,
                "timestamp_utc": ev.timestamp_utc,
                "actor_id": ev.actor_id,
                "event_type": ev.event_type,
                "rule_id": ev.rule_id,
                "payload_sha256": ev.payload_sha256,
                "prev_hash": ev.prev_hash,
                "event_hash": ev.event_hash,
            }
            for ev in chain
        ],
    }


@router.get("/comply/clinics/{clinic_id}/reminders")
def prev_comply_reminders(
    clinic_id: str,
    db: Session = Depends(get_db),
    _actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    mod = _require_sibling("prev-comply", "prev_comply.py")
    row = db.query(ClinicComplianceProfile).filter(ClinicComplianceProfile.clinic_id == cid).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Clinic profile '{cid}' not found.")
    profile_obj = mod.ClinicProfile(
        clinic_name=row.clinic_name,
        district=row.district,
        jurisdiction=row.jurisdiction,
        performs_procedures=row.performs_procedures,
        has_imaging=row.has_imaging,
        dispenses_h1_x=row.dispenses_h1_x,
        multi_doctor=row.multi_doctor,
    )
    readiness = mod.evaluate_readiness(profile_obj, document_expiries=json.loads(row.document_expiries_json or "{}"))
    alerts = [
        {
            "rule_id": item["rule_id"],
            "title": item["title"],
            "severity": item["status"],
            "days_left": item["days_left"],
            "message": f"{item['title']}: {item['note']} {item['action_hint']}",
        }
        for item in readiness["items"]
        if item["status"] in {"red", "amber"}
    ]
    return {"clinic_id": cid, "alert_count": len(alerts), "alerts": alerts}


@router.post("/comply/clinics/{clinic_id}/binder")
def prev_comply_persisted_binder(
    clinic_id: str,
    year: Optional[int] = None,
    db: Session = Depends(get_db),
    actor: Dict[str, str] = Depends(_require_comply_auth),
):
    cid = _sanitize_clinic_id(clinic_id)
    mod = _require_sibling("prev-comply", "prev_comply.py")
    row = db.query(ClinicComplianceProfile).filter(ClinicComplianceProfile.clinic_id == cid).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Clinic profile '{cid}' not found.")
    profile_obj = mod.ClinicProfile(
        clinic_name=row.clinic_name,
        district=row.district,
        jurisdiction=row.jurisdiction,
        performs_procedures=row.performs_procedures,
        has_imaging=row.has_imaging,
        dispenses_h1_x=row.dispenses_h1_x,
        multi_doctor=row.multi_doctor,
    )
    expiries = json.loads(row.document_expiries_json or "{}")
    readiness = mod.evaluate_readiness(profile_obj, document_expiries=expiries)
    bmw_rows = db.query(BMWLogRecord).filter(BMWLogRecord.clinic_id == cid).all()
    bmw_entries = [
        mod.BMWLogEntry(
            log_date=r.log_date,
            yellow_kg=r.yellow_kg,
            red_kg=r.red_kg,
            white_kg=r.white_kg,
            blue_kg=r.blue_kg,
            storage_hours=r.storage_hours,
            cbwtf_receipt_ref=r.cbwtf_receipt_ref,
        )
        for r in bmw_rows
    ]
    bmw_summary = mod.summarize_bmw_logs(
        bmw_entries,
        year=year,
        cbwtf_agreement_expiry=row.cbwtf_agreement_expiry,
    )
    _append_persisted_audit(
        db,
        mod,
        cid,
        actor_id=actor["actor_id"],
        event_type="binder_generated",
        payload={"score": readiness["readiness_score"], "bmw_total_kg": bmw_summary["grand_total_kg"]},
    )
    db.commit()
    chain = _load_audit_chain(db, mod, cid)
    result = mod.build_inspection_binder(profile_obj, readiness, bmw_summary=bmw_summary, audit_chain=chain)
    doc_count = db.query(ComplianceDocument).filter(ComplianceDocument.clinic_id == cid).count()
    result["binder"]["vault_document_count"] = doc_count
    return result


# --- PREV Rehab & Household Nutrition Endpoints ---


@router.get("/rehab/protocols")
def prev_rehab_protocols():
    mod = _require_sibling("prev-rehab", "prev_rehab.py")
    return {"protocols": mod.list_rehab_protocols(), "disclaimer": mod.DISCLAIMER}


@router.post("/rehab/checkin")
def prev_rehab_checkin(payload: RehabCheckInIn):
    mod = _require_sibling("prev-rehab", "prev_rehab.py")
    try:
        return mod.evaluate_rehab_checkin(
            protocol_id=payload.protocol_id,
            current_phase=payload.current_phase,
            pain_during=payload.pain_during,
            pain_next_morning=payload.pain_next_morning,
            stiffness_worse_24h=payload.stiffness_worse_24h,
            red_flags_present=payload.red_flags_present,
            completed_sessions_in_phase=payload.completed_sessions_in_phase,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/rehab/foods")
def prev_rehab_foods(veg_only: bool = False):
    mod = _require_sibling("prev-rehab", "prev_rehab.py")
    return {"foods": mod.list_household_foods(veg_only=veg_only), "disclaimer": mod.DISCLAIMER}


@router.post("/rehab/meals/summary")
def prev_rehab_meals_summary(payload: HomeMealSummaryIn):
    mod = _require_sibling("prev-rehab", "prev_rehab.py")
    try:
        items = [i.model_dump() for i in payload.items]
        return mod.summarize_home_meals(
            items=items,
            target_protein_g=payload.target_protein_g,
            veg_only=payload.veg_only,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
