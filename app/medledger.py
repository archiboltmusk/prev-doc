import base64
import csv
import hashlib
import hmac
import io
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.abdm_adapter import ABDMAdapter
from app.database import (
    ClinicalEvent,
    ConsentArtefact,
    DispenseReceipt,
    DoctorProfile,
    DoctorSigningKey,
    PrescriptionAnchor,
    ProvenanceFlag,
    RevocationEntry,
    SessionLocal,
)

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover
    InvalidSignature = Exception
    Ed25519PublicKey = None

router = APIRouter(prefix="/v1", tags=["MedLedger v2"])
abdm = ABDMAdapter()

LEAF_KEY_TTL_DAYS = 90
MIN_COHORT_FLOOR = 50


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _key_fingerprint(public_key_b64: str, facility_id: Optional[str] = None) -> str:
    raw = f"{public_key_b64.strip()}|{facility_id or ''}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _sign_issuer_cert(key_id: str, doctor_id: int, expires_iso: str) -> str:
    root_secret = os.getenv("MEDLEDGER_ROOT_SECRET")
    if not root_secret:
        if os.getenv("PREV_ENV", os.getenv("ENV", "")).lower() == "production":
            raise HTTPException(
                status_code=503,
                detail="MEDLEDGER_ROOT_SECRET must be configured in production.",
            )
        root_secret = "dev-local-root-secret"
    secret = root_secret.encode("utf-8")
    msg = f"{key_id}|{doctor_id}|{expires_iso}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def _verify_ed25519(public_key_b64: str, message: str, signature_b64: str) -> None:
    if Ed25519PublicKey is None:
        raise HTTPException(
            status_code=503,
            detail="cryptography package is required for Ed25519 verification. Install cryptography>=43.0.0.",
        )
    try:
        pub_bytes = base64.b64decode(public_key_b64, validate=True)
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, message.encode("utf-8"))
    except (ValueError, InvalidSignature):
        raise HTTPException(status_code=401, detail="Invalid Ed25519 signature.")


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _record_flag(db: Session, event_hash: str, rule_code: str, severity: str, detail: str) -> ProvenanceFlag:
    flag = ProvenanceFlag(
        event_hash=event_hash,
        rule_code=rule_code,
        severity=severity,
        detail=detail[:240],
        created_at=datetime.now(timezone.utc),
    )
    db.add(flag)
    return flag


# --- Schemas ---


class KeyRegisterIn(BaseModel):
    doctor_id: int
    public_key_b64: str = Field(..., min_length=32, max_length=128)
    facility_id: Optional[str] = Field(default=None, max_length=64)


class RevokeIn(BaseModel):
    reason_code: str = Field(default="compromised_or_lost", max_length=48)


class RxAnchorIn(BaseModel):
    key_id: str
    patient_token: str = Field(..., min_length=16, max_length=64)
    payload_hash: str = Field(..., min_length=64, max_length=64)
    event_hash: str = Field(..., min_length=64, max_length=64)
    signature_b64: str = Field(..., min_length=64, max_length=128)
    nonce: str = Field(..., min_length=8, max_length=64)
    schedule_class: Literal["OTC", "H", "H1", "X"] = "H"
    consult_mode: Literal["in_person", "video", "audio"] = "in_person"
    max_fills: int = Field(default=1, ge=1, le=12)
    expires_in_hours: int = Field(default=168, ge=1, le=24 * 180)
    facility_id: Optional[str] = Field(default=None, max_length=64)
    source_hash: Optional[str] = Field(default=None, max_length=64)
    codes: Optional[List[str]] = None
    coding_summary: Optional[str] = Field(default=None, max_length=120)
    cohort_bucket: Optional[str] = Field(default=None, max_length=80)
    event_type: str = Field(default="rx_issued", max_length=32)


class DispenseIn(BaseModel):
    pharmacy_id: str = Field(..., min_length=3, max_length=80)
    nonce: str = Field(..., min_length=8, max_length=64)
    bearer_level: Literal["APP_BOUND", "BEARER_ATTESTED"] = "APP_BOUND"


class ConsentIn(BaseModel):
    patient_token: str = Field(..., min_length=16, max_length=64)
    purpose: Literal["care", "recovery", "analytics"]
    abdm_artefact_id: Optional[str] = Field(default=None, max_length=80)
    scope: Optional[dict[str, Any]] = None
    k_rec_wrap_ref: Optional[str] = Field(default=None, max_length=128)
    expires_in_days: int = Field(default=365, ge=1, le=3650)


# --- L1: Delegated 90-day Device Key Registration & Revocation ---


@router.post("/keys/register")
def register_signing_key(payload: KeyRegisterIn, db: Session = Depends(get_db)):
    doc = db.query(DoctorProfile).filter(DoctorProfile.id == payload.doctor_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Doctor not found.")
    if not doc.nmr_verified:
        raise HTTPException(status_code=403, detail="Only NMR-verified doctors can register signing keys.")

    key_id = _key_fingerprint(payload.public_key_b64, payload.facility_id)
    existing = db.query(DoctorSigningKey).filter(DoctorSigningKey.key_id == key_id).first()
    if existing:
        return {
            "key_id": existing.key_id,
            "active": existing.active,
            "expires_at": _as_utc(existing.expires_at).isoformat() if existing.expires_at else None,
            "status": "already_registered",
        }

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=LEAF_KEY_TTL_DAYS)
    cert_sig = _sign_issuer_cert(key_id, doc.id, expires_at.isoformat())
    key = DoctorSigningKey(
        doctor_id=doc.id,
        facility_id=payload.facility_id,
        key_id=key_id,
        public_key_b64=payload.public_key_b64.strip(),
        issuer_cert_sig=cert_sig,
        active=True,
        expires_at=expires_at,
    )
    db.add(key)
    db.commit()
    return {
        "key_id": key.key_id,
        "doctor_id": doc.id,
        "facility_id": key.facility_id,
        "issuer_cert_sig": cert_sig,
        "expires_at": expires_at.isoformat(),
        "active": True,
        "status": "registered",
    }


@router.post("/keys/{key_id}/revoke")
def revoke_signing_key(key_id: str, payload: RevokeIn, db: Session = Depends(get_db)):
    key = db.query(DoctorSigningKey).filter(DoctorSigningKey.key_id == key_id).first()
    if not key:
        raise HTTPException(status_code=404, detail="Signing key not found.")
    if not key.active:
        return {"key_id": key_id, "status": "already_revoked"}
    now = datetime.now(timezone.utc)
    key.active = False
    key.revoked_at = now
    rev = RevocationEntry(
        target_type="key",
        target_id=key_id,
        reason_code=payload.reason_code,
        effective_at=now,
    )
    db.add(rev)
    db.commit()
    db.refresh(rev)
    return {"key_id": key_id, "status": "revoked", "delta_seq": rev.delta_seq}


# --- L2 / L6 / L10: Anchor Signed Prescription ---


@router.post("/rx/anchor")
def anchor_prescription(payload: RxAnchorIn, db: Session = Depends(get_db)):
    # L6: Hard-block Schedule X tele-prescribing under TPG 2020
    if payload.schedule_class == "X" and payload.consult_mode in ("video", "audio"):
        raise HTTPException(
            status_code=403,
            detail="Schedule X prescriptions are prohibited in video/audio teleconsults under TPG 2020.",
        )

    key = (
        db.query(DoctorSigningKey)
        .filter(DoctorSigningKey.key_id == payload.key_id, DoctorSigningKey.active.is_(True))
        .first()
    )
    if not key:
        raise HTTPException(status_code=404, detail="Active signing key not found.")
    if key.expires_at and _as_utc(key.expires_at) < datetime.now(timezone.utc):
        raise HTTPException(status_code=403, detail="Signing key certificate expired (90d TTL).")

    _verify_ed25519(key.public_key_b64, payload.event_hash, payload.signature_b64)

    if db.query(ClinicalEvent).filter(ClinicalEvent.event_hash == payload.event_hash).first():
        raise HTTPException(status_code=409, detail="Event hash already anchored.")

    # L5: dp_eligible is True ONLY if unbundled analytics consent exists and is not revoked
    has_analytics_consent = (
        db.query(ConsentArtefact)
        .filter(
            ConsentArtefact.patient_token == payload.patient_token,
            ConsentArtefact.purpose == "analytics",
            ConsentArtefact.revoked_at.is_(None),
        )
        .first()
        is not None
    )

    prev = (
        db.query(ClinicalEvent)
        .filter(ClinicalEvent.patient_token == payload.patient_token)
        .order_by(ClinicalEvent.id.desc())
        .first()
    )
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=payload.expires_in_hours)
    is_controlled = payload.schedule_class in ("H1", "X")

    event = ClinicalEvent(
        event_id=str(uuid.uuid4()),
        patient_token=payload.patient_token,
        doctor_id=key.doctor_id,
        facility_id=payload.facility_id or key.facility_id,
        key_id=key.key_id,
        event_type=payload.event_type,
        consult_mode=payload.consult_mode,
        prev_event_hash=prev.event_hash if prev else None,
        payload_hash=payload.payload_hash,
        source_hash=payload.source_hash,
        event_hash=payload.event_hash,
        signature_b64=payload.signature_b64,
        codes_json=json.dumps(payload.codes) if payload.codes else None,
        coding_summary=payload.coding_summary,
        cohort_bucket=payload.cohort_bucket,
        dp_eligible=has_analytics_consent,
        issued_at=now,
    )
    anchor = PrescriptionAnchor(
        event_hash=payload.event_hash,
        schedule_class=payload.schedule_class,
        consult_mode=payload.consult_mode,
        nonce=payload.nonce,
        max_fills=payload.max_fills,
        fills_used=0,
        is_controlled=is_controlled,
        expires_at=expires_at,
        revoked=False,
    )
    db.add(event)
    db.flush()
    db.add(anchor)
    db.flush()

    # L10: Token-hopping detection on controlled (H1/X) Rx across distinct facilities in 48h
    flags_raised: List[str] = []
    if is_controlled:
        cutoff = now - timedelta(hours=48)
        recent_facs = {
            r.facility_id
            for r in db.query(ClinicalEvent)
            .join(PrescriptionAnchor, ClinicalEvent.event_hash == PrescriptionAnchor.event_hash)
            .filter(
                ClinicalEvent.patient_token == payload.patient_token,
                PrescriptionAnchor.is_controlled.is_(True),
                ClinicalEvent.issued_at >= cutoff,
                ClinicalEvent.facility_id.isnot(None),
            )
            .all()
        }
        if len(recent_facs) >= 2:
            _record_flag(
                db,
                event.event_hash,
                "TOKEN_HOPPING_48H",
                "high",
                f"Controlled Rx issued across {len(recent_facs)} facilities within 48h.",
            )
            flags_raised.append("TOKEN_HOPPING_48H")

    db.commit()
    abdm_sync = abdm.sync_event_anchor(event.event_hash, event.patient_token)

    return {
        "event_id": event.event_id,
        "event_hash": event.event_hash,
        "prev_event_hash": event.prev_event_hash,
        "schedule_class": anchor.schedule_class,
        "dp_eligible": event.dp_eligible,
        "max_fills": anchor.max_fills,
        "expires_at": _as_utc(anchor.expires_at).isoformat(),
        "flags_raised": flags_raised,
        "abdm_sync": abdm_sync,
    }


# --- Verify & Dispense (Single-Fill Lock + Nonce Replay + Bearer Gate) ---


@router.get("/rx/verify/{event_hash}")
def verify_prescription(event_hash: str, db: Session = Depends(get_db)):
    event = db.query(ClinicalEvent).filter(ClinicalEvent.event_hash == event_hash).first()
    if not event:
        raise HTTPException(status_code=404, detail="Prescription event not found.")
    anchor = db.query(PrescriptionAnchor).filter(PrescriptionAnchor.event_hash == event_hash).first()
    key = db.query(DoctorSigningKey).filter(DoctorSigningKey.key_id == event.key_id).first()
    doc = db.query(DoctorProfile).filter(DoctorProfile.id == event.doctor_id).first()
    now = datetime.now(timezone.utc)
    expired = bool(anchor and _as_utc(anchor.expires_at) < now)
    key_active = bool(key and key.active and (not key.expires_at or _as_utc(key.expires_at) >= now))
    valid = bool(
        anchor
        and not anchor.revoked
        and not expired
        and anchor.fills_used < anchor.max_fills
        and key_active
        and doc
        and doc.nmr_verified
    )
    return {
        "valid": valid,
        "event_hash": event.event_hash,
        "key_id": event.key_id,
        "key_active": key_active,
        "nmr_id": doc.nmr_id if doc else None,
        "nmr_verified": bool(doc and doc.nmr_verified),
        "schedule_class": anchor.schedule_class if anchor else None,
        "consult_mode": anchor.consult_mode if anchor else None,
        "fills_used": anchor.fills_used if anchor else 0,
        "max_fills": anchor.max_fills if anchor else 0,
        "revoked": bool(anchor and anchor.revoked),
        "expired": expired,
        "expires_at": _as_utc(anchor.expires_at).isoformat() if anchor else None,
    }


@router.post("/rx/{event_hash}/dispense")
def dispense_prescription(event_hash: str, payload: DispenseIn, db: Session = Depends(get_db)):
    anchor = db.query(PrescriptionAnchor).filter(PrescriptionAnchor.event_hash == event_hash).first()
    if not anchor:
        raise HTTPException(status_code=404, detail="Prescription anchor not found.")
    if anchor.revoked:
        raise HTTPException(status_code=409, detail="Prescription has been revoked.")
    if _as_utc(anchor.expires_at) < datetime.now(timezone.utc):
        raise HTTPException(status_code=409, detail="Prescription has expired.")

    # L2: Block BEARER_ATTESTED (screenshot) fills on Schedule H1/X drugs
    if anchor.schedule_class in ("H1", "X") and payload.bearer_level != "APP_BOUND":
        raise HTTPException(
            status_code=403,
            detail="Schedule H1/X prescriptions require APP_BOUND holder presentation.",
        )

    # L2: Nonce verification & replay lock
    if anchor.nonce and payload.nonce != anchor.nonce:
        raise HTTPException(status_code=403, detail="QR presentation nonce mismatch.")
    dup_nonce = (
        db.query(DispenseReceipt)
        .filter(DispenseReceipt.event_hash == event_hash, DispenseReceipt.nonce == payload.nonce)
        .first()
    )
    if dup_nonce:
        raise HTTPException(status_code=409, detail="Replay blocked: nonce already redeemed.")

    if anchor.fills_used >= anchor.max_fills:
        raise HTTPException(status_code=409, detail="Prescription already dispensed (max fills reached).")

    now = datetime.now(timezone.utc)
    anchor.fills_used += 1
    fill_number = anchor.fills_used
    receipt_hash = hashlib.sha256(
        f"{event_hash}|{payload.pharmacy_id}|{fill_number}|{payload.nonce}|{now.isoformat()}".encode("utf-8")
    ).hexdigest()
    receipt = DispenseReceipt(
        event_hash=event_hash,
        nonce=payload.nonce,
        pharmacy_id=payload.pharmacy_id,
        fill_number=fill_number,
        bearer_level=payload.bearer_level,
        schedule_class=anchor.schedule_class,
        dispensed_at=now,
        receipt_hash=receipt_hash,
    )
    db.add(receipt)

    # L10: Fast-fill collusion signal on controlled drugs (<5 min from issue)
    event = db.query(ClinicalEvent).filter(ClinicalEvent.event_hash == event_hash).first()
    flags_raised: List[str] = []
    if anchor.is_controlled and event and (now - _as_utc(event.issued_at)).total_seconds() < 300:
        _record_flag(
            db,
            event_hash,
            "FAST_CONTROLLED_FILL",
            "warn",
            f"Controlled Rx filled within 5 min at {payload.pharmacy_id}.",
        )
        flags_raised.append("FAST_CONTROLLED_FILL")

    db.commit()
    return {
        "status": "dispensed",
        "event_hash": event_hash,
        "pharmacy_id": payload.pharmacy_id,
        "schedule_class": anchor.schedule_class,
        "bearer_level": payload.bearer_level,
        "fill_number": fill_number,
        "fills_remaining": anchor.max_fills - fill_number,
        "receipt_hash": receipt_hash,
        "flags_raised": flags_raised,
    }


# --- L3 / L5: Unbundled Consent & Revocation (Preserves Statutory Receipts) ---


@router.post("/consents")
def grant_consent(payload: ConsentIn, db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    cid = str(uuid.uuid4())
    artefact = ConsentArtefact(
        consent_id=cid,
        patient_token=payload.patient_token,
        abdm_artefact_id=payload.abdm_artefact_id,
        purpose=payload.purpose,
        scope_json=json.dumps(payload.scope) if payload.scope else None,
        k_rec_wrap_ref=payload.k_rec_wrap_ref,
        granted_at=now,
        expires_at=now + timedelta(days=payload.expires_in_days),
    )
    db.add(artefact)
    if payload.purpose == "analytics":
        db.query(ClinicalEvent).filter(ClinicalEvent.patient_token == payload.patient_token).update(
            {ClinicalEvent.dp_eligible: True}
        )
    db.commit()
    sync = abdm.sync_consent_artefact(cid, payload.abdm_artefact_id)
    return {"consent_id": cid, "purpose": payload.purpose, "abdm_sync": sync}


@router.post("/consents/{consent_id}/revoke")
def revoke_consent(consent_id: str, payload: RevokeIn, db: Session = Depends(get_db)):
    artefact = db.query(ConsentArtefact).filter(ConsentArtefact.consent_id == consent_id).first()
    if not artefact:
        raise HTTPException(status_code=404, detail="Consent artefact not found.")
    if artefact.revoked_at is not None:
        return {"consent_id": consent_id, "status": "already_revoked"}
    now = datetime.now(timezone.utc)
    artefact.revoked_at = now
    rev = RevocationEntry(
        target_type="consent",
        target_id=consent_id,
        reason_code=payload.reason_code,
        effective_at=now,
    )
    db.add(rev)
    # L3 + L5: Revoking analytics immediately excludes future DP cohort inclusion,
    # while leaving statutory DispenseReceipt audit rows completely untouched.
    if artefact.purpose == "analytics":
        db.query(ClinicalEvent).filter(ClinicalEvent.patient_token == artefact.patient_token).update(
            {ClinicalEvent.dp_eligible: False}
        )
    db.commit()
    db.refresh(rev)
    return {"consent_id": consent_id, "status": "revoked", "delta_seq": rev.delta_seq}


# --- Offline Revocation Delta Sync, Statutory H1/X CSV, & Doctor Export ---


@router.get("/revocations")
def list_revocations(since: int = Query(default=0, ge=0), db: Session = Depends(get_db)):
    rows = (
        db.query(RevocationEntry)
        .filter(RevocationEntry.delta_seq > since)
        .order_by(RevocationEntry.delta_seq.asc())
        .all()
    )
    return {
        "since": since,
        "latest_seq": rows[-1].delta_seq if rows else since,
        "items": [
            {
                "delta_seq": r.delta_seq,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "reason_code": r.reason_code,
                "effective_at": _as_utc(r.effective_at).isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/pharmacies/{pharmacy_id}/h1-register.csv", response_class=PlainTextResponse)
def export_h1_register(pharmacy_id: str, db: Session = Depends(get_db)):
    rows = (
        db.query(DispenseReceipt, ClinicalEvent, DoctorProfile)
        .join(ClinicalEvent, DispenseReceipt.event_hash == ClinicalEvent.event_hash)
        .join(DoctorProfile, ClinicalEvent.doctor_id == DoctorProfile.id)
        .filter(
            DispenseReceipt.pharmacy_id == pharmacy_id,
            DispenseReceipt.schedule_class.in_(["H1", "X"]),
        )
        .order_by(DispenseReceipt.dispensed_at.asc())
        .all()
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["dispensed_at_utc", "schedule_class", "doctor_nmr_id", "facility_id", "event_hash", "fill_number", "bearer_level", "receipt_hash"])
    for rec, ev, doc in rows:
        writer.writerow([
            _as_utc(rec.dispensed_at).isoformat(),
            rec.schedule_class,
            doc.nmr_id or "",
            ev.facility_id or "",
            rec.event_hash,
            rec.fill_number,
            rec.bearer_level,
            rec.receipt_hash,
        ])
    return PlainTextResponse(content=buf.getvalue(), media_type="text/csv")


@router.get("/doctors/{doctor_id}/export")
def export_doctor_portability_bundle(doctor_id: int, db: Session = Depends(get_db)):
    doc = db.query(DoctorProfile).filter(DoctorProfile.id == doctor_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Doctor not found.")
    events = db.query(ClinicalEvent).filter(ClinicalEvent.doctor_id == doctor_id).all()
    keys = db.query(DoctorSigningKey).filter(DoctorSigningKey.doctor_id == doctor_id).all()
    return {
        "schema_version": "medledger-v2",
        "exported_at_utc": datetime.now(timezone.utc).isoformat(),
        "doctor": {"id": doc.id, "nmr_id": doc.nmr_id, "hpr_id": doc.hpr_id, "nmr_verified": doc.nmr_verified},
        "keys": [
            {"key_id": k.key_id, "facility_id": k.facility_id, "active": k.active, "expires_at": _as_utc(k.expires_at).isoformat() if k.expires_at else None}
            for k in keys
        ],
        "events": [
            {
                "event_id": e.event_id,
                "event_hash": e.event_hash,
                "prev_event_hash": e.prev_event_hash,
                "event_type": e.event_type,
                "consult_mode": e.consult_mode,
                "facility_id": e.facility_id,
                "coding_summary": e.coding_summary,
                "cohort_bucket": e.cohort_bucket,
                "dp_eligible": e.dp_eligible,
                "issued_at": _as_utc(e.issued_at).isoformat(),
            }
            for e in events
        ],
    }


# --- 2026 Market Upgrades: Jan Aushadhi Generic Lookup & OPD-to-IPD Claim Defense Packet ---

_STARTER_JAN_AUSHADHI_INDEX: List[dict[str, Any]] = [
    {
        "generic_name": "Telmisartan 40mg Tablet",
        "therapeutic_class": "Antihypertensive (ARB)",
        "common_aliases": ["telmisartan", "telma", "tazloc", "bp"],
        "chronic_program": "CVD / Hypertension",
        "on_site_pod_stock": False,
        "nti_flag": False,
        "qc_status": "verify_batch_at_kendra",
        "comparator_note": "Generic first when batch QC verified; recheck BP in 2–4 wks on switch.",
    },
    {
        "generic_name": "Amlodipine 5mg Tablet",
        "therapeutic_class": "Antihypertensive (CCB)",
        "common_aliases": ["amlodipine", "amlokind", "stamlo", "bp"],
        "chronic_program": "CVD / Hypertension",
        "on_site_pod_stock": True,
        "nti_flag": False,
        "qc_status": "verify_batch_at_kendra",
        "comparator_note": "Generic first; standard first-line NCD molecule.",
    },
    {
        "generic_name": "Atorvastatin 10mg / 20mg Tablet",
        "therapeutic_class": "Lipid-Lowering (Statin)",
        "common_aliases": ["atorvastatin", "atorva", "lipitor", "cholesterol", "lipid"],
        "chronic_program": "CVD / Dyslipidemia",
        "on_site_pod_stock": False,
        "nti_flag": False,
        "qc_status": "verify_batch_at_kendra",
        "comparator_note": "Generic first; confirm lipid panel at 8–12 wks.",
    },
    {
        "generic_name": "Metformin 500mg SR Tablet",
        "therapeutic_class": "Antidiabetic (Biguanide)",
        "common_aliases": ["metformin", "glycomet", "glucophage", "diabetes"],
        "chronic_program": "Type 2 Diabetes",
        "on_site_pod_stock": True,
        "nti_flag": False,
        "qc_status": "verify_batch_at_kendra",
        "comparator_note": "Generic first; track fasting glucose / HbA1c trend.",
    },
    {
        "generic_name": "Glimepiride 1mg / 2mg Tablet",
        "therapeutic_class": "Antidiabetic (Sulfonylurea)",
        "common_aliases": ["glimepiride", "amaryl", "glimy", "diabetes"],
        "chronic_program": "Type 2 Diabetes",
        "on_site_pod_stock": False,
        "nti_flag": True,
        "qc_status": "comparator_optional",
        "comparator_note": "Keep consistent brand/batch; watch for hypoglycemia or glycemic drift.",
    },
    {
        "generic_name": "Levothyroxine Sodium 50mcg Tablet",
        "therapeutic_class": "Thyroid Hormone",
        "common_aliases": ["levothyroxine", "thyronorm", "eltroxin", "thyroid"],
        "chronic_program": "Hypothyroidism",
        "on_site_pod_stock": False,
        "nti_flag": True,
        "qc_status": "comparator_optional",
        "comparator_note": "Narrow therapeutic index: retain comparator brand unless TSH checked 6–8 wks post-switch.",
    },
    {
        "generic_name": "Pantoprazole 40mg Tablet",
        "therapeutic_class": "PPI (Acid Suppression)",
        "common_aliases": ["pantoprazole", "pan 40", "pantocid", "acidity"],
        "chronic_program": "GI Starter Kit",
        "on_site_pod_stock": True,
        "nti_flag": False,
        "qc_status": "verify_batch_at_kendra",
        "comparator_note": "Generic first for short-course GI relief.",
    },
    {
        "generic_name": "Aspirin 75mg Gastro-Resistant Tablet",
        "therapeutic_class": "Antiplatelet",
        "common_aliases": ["aspirin", "ecosprin", "cvd"],
        "chronic_program": "CVD Secondary Prevention",
        "on_site_pod_stock": True,
        "nti_flag": False,
        "qc_status": "verify_batch_at_kendra",
        "comparator_note": "Generic first; verify gastro-resistant coating batch.",
    },
]


@router.get("/jan-aushadhi/lookup")
def lookup_jan_aushadhi_generics(q: str = Query(default="", max_length=80)):
    term = q.strip().lower()
    if not term:
        matches = _STARTER_JAN_AUSHADHI_INDEX
    else:
        matches = [
            item
            for item in _STARTER_JAN_AUSHADHI_INDEX
            if term in item["generic_name"].lower()
            or term in item["therapeutic_class"].lower()
            or term in item["chronic_program"].lower()
            or any(term in alias for alias in item["common_aliases"])
        ]
    return {
        "query": q,
        "catalog_type": "starter_local_index",
        "fulfillment_model": "batch_verified_generic_first",
        "verify_price_and_stock_at_kendra": True,
        "count": len(matches),
        "items": [
            {
                "generic_name": m["generic_name"],
                "therapeutic_class": m["therapeutic_class"],
                "chronic_program": m["chronic_program"],
                "on_site_pod_stock": m["on_site_pod_stock"],
                "nti_flag": m["nti_flag"],
                "qc_status": m["qc_status"],
                "comparator_note": m["comparator_note"],
            }
            for m in matches
        ],
    }


@router.get("/patients/{patient_token}/claim-defense-packet")
def export_claim_defense_packet(
    patient_token: str,
    since_hours: int = Query(default=720, ge=1, le=24 * 365),
    db: Session = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)
    events = (
        db.query(ClinicalEvent)
        .filter(
            ClinicalEvent.patient_token == patient_token,
            ClinicalEvent.issued_at >= cutoff,
        )
        .order_by(ClinicalEvent.id.asc())
        .all()
    )
    if not events:
        raise HTTPException(
            status_code=404,
            detail="No clinical events found for this patient token in the requested window.",
        )

    all_hashes = [e.event_hash for e in events]
    anchors_by_hash = {
        a.event_hash: a
        for a in db.query(PrescriptionAnchor)
        .filter(PrescriptionAnchor.event_hash.in_(all_hashes))
        .all()
    }
    receipts_by_hash: dict[str, List[DispenseReceipt]] = {}
    for r in (
        db.query(DispenseReceipt)
        .filter(DispenseReceipt.event_hash.in_(all_hashes))
        .order_by(DispenseReceipt.dispensed_at.asc())
        .all()
    ):
        receipts_by_hash.setdefault(r.event_hash, []).append(r)
    flags_by_hash: dict[str, List[ProvenanceFlag]] = {}
    for f in (
        db.query(ProvenanceFlag)
        .filter(ProvenanceFlag.event_hash.in_(all_hashes))
        .all()
    ):
        flags_by_hash.setdefault(f.event_hash, []).append(f)

    chain_intact = True
    prev_seen: Optional[str] = None
    timeline: List[dict[str, Any]] = []
    for idx, ev in enumerate(events):
        if idx > 0 and ev.prev_event_hash != prev_seen:
            chain_intact = False
        prev_seen = ev.event_hash
        anchor = anchors_by_hash.get(ev.event_hash)
        recs = receipts_by_hash.get(ev.event_hash, [])
        flgs = flags_by_hash.get(ev.event_hash, [])
        timeline.append(
            {
                "event_id": ev.event_id,
                "event_hash": ev.event_hash,
                "prev_event_hash": ev.prev_event_hash,
                "issued_at_utc": _as_utc(ev.issued_at).isoformat(),
                "event_type": ev.event_type,
                "consult_mode": ev.consult_mode,
                "facility_id": ev.facility_id,
                "coding_summary": ev.coding_summary,
                "payload_hash": ev.payload_hash,
                "schedule_class": anchor.schedule_class if anchor else None,
                "dispense_count": len(recs),
                "dispensed_timestamps_utc": [
                    _as_utc(r.dispensed_at).isoformat() for r in recs
                ],
                "provenance_flags": [f.rule_code for f in flgs],
            }
        )

    packet_core = {
        "schema_version": "medledger-claim-defense-v1",
        "patient_token": patient_token,
        "window_hours": since_hours,
        "event_count": len(timeline),
        "hash_chain_intact": chain_intact,
        "zero_raw_phi_on_server": True,
        "timeline": timeline,
    }
    canonical = json.dumps(packet_core, sort_keys=True, separators=(",", ":"))
    packet_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    secret = os.getenv("MEDLEDGER_ROOT_SECRET", "dev-local-root-secret").encode("utf-8")
    packet_sig = hmac.new(secret, packet_hash.encode("utf-8"), hashlib.sha256).hexdigest()

    return {
        **packet_core,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "packet_hash": packet_hash,
        "packet_hmac_sig": packet_sig,
        "verification_note": "Attach patient-decrypted local Rx notes from PulseVault to match payload_hash values during TPA/insurer review.",
    }

