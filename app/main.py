import os
import secrets
from datetime import date
from pathlib import Path
from typing import Optional
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from app.automations import run_daily_automations
from app.database import (
    CredentialVault,
    DoctorProfile,
    MedAlert,
    PodCheckIn,
    PodDeviceKey,
    ProcedureLog,
    SessionLocal,
    WaitlistSignup,
    init_db,
)
from app.scoring import compute_skillwise_score
from app.medledger import router as medledger_router

BASE_DIR = Path(__file__).resolve().parent.parent

app = FastAPI(
    title="PREV Doc API",
    description="Credential Vault, 4-Track Skillwise Rank, QR Procedural Logbook, MedAlerts & MedLedger Engine",
    version="2.0.0",
)
app.include_router(medledger_router)


@app.on_event("startup")
def on_startup() -> None:
    init_db()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class WaitlistIn(BaseModel):
    email: EmailStr
    reg_no: Optional[str] = None
    tier: Optional[str] = None


class SimulateIn(BaseModel):
    nmr_verified: bool = True
    has_bls: bool = True
    has_acls: bool = True
    has_atls: bool = False
    verified_procedures: int = 50
    cme_hours: float = 18.0
    pubmed_count: int = 1


class DoctorCreate(BaseModel):
    full_name: str
    email: EmailStr
    nmr_id: Optional[str] = None
    hpr_id: Optional[str] = None
    specialty: str = "General / MBBS"
    nmr_verified: bool = True


class CredentialIn(BaseModel):
    category: str
    title: str
    issuer: Optional[str] = None
    issued_on: Optional[date] = None
    expires_on: Optional[date] = None


class ProcedureIn(BaseModel):
    procedure_name: str
    case_count: int = 1
    consultant_nmr: str
    logged_on: Optional[date] = None


@app.get("/", include_in_schema=False)
def serve_landing():
    return FileResponse(BASE_DIR / "index.html")


@app.get("/prev", include_in_schema=False)
def serve_prev_landing():
    return FileResponse(BASE_DIR / "prev.html")


@app.get("/desk", include_in_schema=False)
def serve_desk():
    return FileResponse(BASE_DIR / "desk.html")


@app.get("/pass", include_in_schema=False)
def serve_pass_pwa():
    return FileResponse(BASE_DIR / "pass.html")


@app.get("/manifest-pass.json", include_in_schema=False)
def serve_pass_manifest():
    return FileResponse(BASE_DIR / "manifest-pass.json", media_type="application/manifest+json")


@app.get("/sw-pass.js", include_in_schema=False)
def serve_pass_sw():
    return FileResponse(BASE_DIR / "sw-pass.js", media_type="application/javascript")


@app.get("/pod", include_in_schema=False)
def serve_pod_ops():
    return FileResponse(BASE_DIR / "pod.html")


@app.get("/admin", include_in_schema=False)
def serve_admin_console():
    return FileResponse(BASE_DIR / "admin.html")


@app.get("/privacy", include_in_schema=False)
def serve_privacy():
    return FileResponse(BASE_DIR / "privacy.html")


@app.get("/api/admin/overview")
def admin_overview(
    token: Optional[str] = None,
    x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token"),
    db: Session = Depends(get_db),
):
    expected = os.getenv("ADMIN_TOKEN", "").strip()
    if expected:
        provided = (x_admin_token or token or "").strip()
        if not secrets.compare_digest(provided, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing admin token")
    waitlist = db.query(WaitlistSignup).order_by(WaitlistSignup.id.desc()).limit(25).all()
    waitlist_total = db.query(WaitlistSignup).count()
    doctors_total = db.query(DoctorProfile).count()
    doctors_verified = db.query(DoctorProfile).filter(DoctorProfile.nmr_verified.is_(True)).count()
    procedures_total = db.query(ProcedureLog).count()
    return {
        "waitlist_total": waitlist_total,
        "doctors_total": doctors_total,
        "doctors_verified": doctors_verified,
        "procedures_total": procedures_total,
        "recent_waitlist": [
            {
                "email": w.email,
                "reg_no": w.reg_no,
                "created_at": w.created_at.isoformat() if getattr(w, "created_at", None) else "",
            }
            for w in waitlist
        ],
    }


@app.get("/favicon.svg", include_in_schema=False)
def serve_favicon():
    return FileResponse(BASE_DIR / "favicon.svg", media_type="image/svg+xml")


@app.get("/robots.txt", include_in_schema=False)
def serve_robots():
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("User-agent: *\nAllow: /\nAllow: /prev\nAllow: /desk\n")


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "PREV Doc"}


@app.post("/api/waitlist")
def join_waitlist(payload: WaitlistIn, db: Session = Depends(get_db)):
    existing = db.query(WaitlistSignup).filter(WaitlistSignup.email == payload.email).first()
    if existing:
        return {"status": "already_registered", "email": existing.email, "tier": payload.tier}
    saved_ref = payload.reg_no or (f"tier:{payload.tier}" if payload.tier else None)
    entry = WaitlistSignup(email=payload.email, reg_no=saved_ref)
    db.add(entry)
    db.commit()
    return {"status": "queued", "email": entry.email, "tier": payload.tier}


@app.post("/api/score/simulate")
def simulate_score(payload: SimulateIn):
    dummy_doc = DoctorProfile(
        full_name="Simulator",
        email="sim@superdoc.in",
        nmr_verified=payload.nmr_verified,
        cme_hours_annual=payload.cme_hours,
        pubmed_count=payload.pubmed_count,
    )
    creds = []
    if payload.has_bls:
        creds.append(CredentialVault(category="emergency", title="BLS", verified=True))
    if payload.has_acls:
        creds.append(CredentialVault(category="emergency", title="ACLS", verified=True))
    if payload.has_atls:
        creds.append(CredentialVault(category="emergency", title="ATLS", verified=True))
    procs = [
        ProcedureLog(
            procedure_name="Verified Cases",
            case_count=payload.verified_procedures,
            qr_token="sim",
            qr_verified=True,
            logged_on=date.today(),
        )
    ]
    breakdown = compute_skillwise_score(dummy_doc, creds, procs)
    return breakdown.__dict__


@app.post("/api/doctors")
def create_doctor(payload: DoctorCreate, db: Session = Depends(get_db)):
    if db.query(DoctorProfile).filter(DoctorProfile.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Doctor email already exists")
    doc = DoctorProfile(
        full_name=payload.full_name,
        email=payload.email,
        nmr_id=payload.nmr_id,
        hpr_id=payload.hpr_id,
        specialty=payload.specialty,
        nmr_verified=payload.nmr_verified,
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    breakdown = compute_skillwise_score(doc, [], [])
    doc.total_score = breakdown.total_score
    doc.tier = breakdown.tier
    db.commit()
    return {"id": doc.id, "total_score": doc.total_score, "tier": doc.tier}


@app.post("/api/doctors/{doctor_id}/credentials")
def add_credential(doctor_id: int, payload: CredentialIn, db: Session = Depends(get_db)):
    doc = db.query(DoctorProfile).filter(DoctorProfile.id == doctor_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Doctor not found")
    cred = CredentialVault(
        doctor_id=doctor_id,
        category=payload.category,
        title=payload.title,
        issuer=payload.issuer,
        issued_on=payload.issued_on,
        expires_on=payload.expires_on,
        verified=True,
    )
    db.add(cred)
    db.commit()
    creds = db.query(CredentialVault).filter(CredentialVault.doctor_id == doctor_id).all()
    procs = db.query(ProcedureLog).filter(ProcedureLog.doctor_id == doctor_id).all()
    breakdown = compute_skillwise_score(doc, creds, procs)
    doc.total_score = breakdown.total_score
    doc.tier = breakdown.tier
    db.commit()
    return {"credential_id": cred.id, "updated_score": breakdown.__dict__}


@app.post("/api/doctors/{doctor_id}/procedures/qr-signoff")
def qr_signoff_procedure(doctor_id: int, payload: ProcedureIn, db: Session = Depends(get_db)):
    doc = db.query(DoctorProfile).filter(DoctorProfile.id == doctor_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Doctor not found")
    proc = ProcedureLog(
        doctor_id=doctor_id,
        procedure_name=payload.procedure_name,
        case_count=payload.case_count,
        qr_token=secrets.token_hex(8),
        consultant_nmr=payload.consultant_nmr,
        qr_verified=True,
        logged_on=payload.logged_on or date.today(),
    )
    db.add(proc)
    db.commit()
    creds = db.query(CredentialVault).filter(CredentialVault.doctor_id == doctor_id).all()
    procs = db.query(ProcedureLog).filter(ProcedureLog.doctor_id == doctor_id).all()
    breakdown = compute_skillwise_score(doc, creds, procs)
    doc.total_score = breakdown.total_score
    doc.tier = breakdown.tier
    db.commit()
    return {"qr_token": proc.qr_token, "updated_score": breakdown.__dict__}


@app.get("/api/doctors/{doctor_id}/alerts")
def list_alerts(doctor_id: int, db: Session = Depends(get_db)):
    alerts = (
        db.query(MedAlert)
        .filter(MedAlert.doctor_id == doctor_id)
        .order_by(MedAlert.created_at.desc())
        .all()
    )
    return [
        {
            "id": a.id,
            "type": a.alert_type,
            "title": a.title,
            "message": a.message,
            "action_label": a.action_label,
            "is_read": a.is_read,
        }
        for a in alerts
    ]


@app.post("/api/automations/run")
def trigger_automations(
    token: Optional[str] = None,
    x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token"),
    db: Session = Depends(get_db),
):
    _require_optional_token("ADMIN_TOKEN", x_admin_token or token, "Invalid or missing admin token")
    return run_daily_automations(db)


def _verify_p256_raw(pub_b64: str, sig_b64: str, canonical: str) -> bool:
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    def b64url_decode(val: str) -> bytes:
        pad = "=" * ((4 - len(val) % 4) % 4)
        return base64.urlsafe_b64decode(val + pad)

    try:
        pub_bytes = b64url_decode(pub_b64)
        sig_bytes = b64url_decode(sig_b64)
        if len(pub_bytes) != 65 or pub_bytes[0] != 0x04 or len(sig_bytes) != 64:
            return False
        pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_bytes)
        r = int.from_bytes(sig_bytes[:32], "big")
        s = int.from_bytes(sig_bytes[32:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        pub_key.verify(der_sig, canonical.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _require_optional_token(env_name: str, header_val: Optional[str], detail: str) -> None:
    expected = os.getenv(env_name, "").strip()
    if not expected:
        if os.getenv("ENV", "").strip().lower() == "production":
            raise HTTPException(status_code=503, detail=f"{env_name} must be configured in production")
        return
    provided = (header_val or "").strip()
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail=detail)


class PodCheckInIn(BaseModel):
    patient_token: str
    pub_key_b64: str
    sig: str
    date: str
    stepsOk: bool
    activeOk: bool
    sleepOk: bool
    nonce: str
    exp: int
    score: int
    tier: str
    bp_flag: Optional[str] = "none"


@app.get("/api/pod/keys/{patient_token}")
def get_pod_pinned_key(
    patient_token: str,
    x_pod_token: Optional[str] = Header(default=None, alias="X-Pod-Token"),
    db: Session = Depends(get_db),
):
    _require_optional_token("POD_STAFF_TOKEN", x_pod_token, "Invalid or missing pod staff token")
    row = db.query(PodDeviceKey).filter(PodDeviceKey.patient_token == patient_token).first()
    if not row:
        return {"pinned": False, "patient_token": patient_token, "pub_key_b64": None}
    return {"pinned": True, "patient_token": row.patient_token, "pub_key_b64": row.pub_key_b64}


@app.delete("/api/pod/keys/{patient_token}")
def reset_pod_pinned_key(
    patient_token: str,
    token: Optional[str] = None,
    x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token"),
    db: Session = Depends(get_db),
):
    _require_optional_token("ADMIN_TOKEN", x_admin_token or token, "Invalid or missing admin token")
    row = db.query(PodDeviceKey).filter(PodDeviceKey.patient_token == patient_token).first()
    if not row:
        return {"status": "not_found", "patient_token": patient_token}
    db.delete(row)
    db.commit()
    return {"status": "unpinned", "patient_token": patient_token}


@app.post("/api/pod/checkin")
def record_pod_checkin(
    payload: PodCheckInIn,
    x_pod_token: Optional[str] = Header(default=None, alias="X-Pod-Token"),
    db: Session = Depends(get_db),
):
    import time
    from sqlalchemy.exc import IntegrityError

    _require_optional_token("POD_STAFF_TOKEN", x_pod_token, "Invalid or missing pod staff token")
    now_sec = int(time.time())
    if payload.exp + 60 < now_sec:
        raise HTTPException(status_code=400, detail="expired_qr")

    bp_flag = payload.bp_flag or "none"
    canonical = (
        f"v3|{payload.date}|{payload.score}|{payload.tier}|"
        f"{str(payload.stepsOk).lower()}|{str(payload.activeOk).lower()}|{str(payload.sleepOk).lower()}|"
        f"{bp_flag}|{payload.exp}|{payload.nonce}"
    )
    if not _verify_p256_raw(payload.pub_key_b64, payload.sig, canonical):
        raise HTTPException(status_code=400, detail="invalid_signature")

    if db.query(PodCheckIn).filter(PodCheckIn.nonce == payload.nonce).first():
        raise HTTPException(status_code=409, detail="replayed_nonce")

    pin_state = "unpinned"
    if payload.patient_token != "pt-anon":
        key_row = db.query(PodDeviceKey).filter(PodDeviceKey.patient_token == payload.patient_token).first()
        if not key_row:
            db.add(PodDeviceKey(patient_token=payload.patient_token, pub_key_b64=payload.pub_key_b64))
            pin_state = "newly_pinned"
        elif key_row.pub_key_b64 != payload.pub_key_b64:
            raise HTTPException(status_code=403, detail="key_mismatch")
        else:
            pin_state = "match"

    # Prune check-in records older than 30 days to keep nonce storage bounded
    db.query(PodCheckIn).filter(PodCheckIn.exp_epoch < now_sec - 30 * 86400).delete()
    db.add(PodCheckIn(
        patient_token=payload.patient_token,
        nonce=payload.nonce,
        exp_epoch=payload.exp,
        score=payload.score,
        tier=payload.tier,
        bp_flag=bp_flag,
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        if db.query(PodCheckIn).filter(PodCheckIn.nonce == payload.nonce).first():
            raise HTTPException(status_code=409, detail="replayed_nonce")
        raise HTTPException(status_code=403, detail="key_mismatch")

    return {"status": "recorded", "pin_state": pin_state, "patient_token": payload.patient_token}


from .sync_relay import router as sync_relay_router
from .prev_engines_router import router as prev_engines_router
app.include_router(sync_relay_router)
app.include_router(prev_engines_router)
