import os
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./superdoc.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DoctorProfile(Base):
    __tablename__ = "doctor_profiles"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(160), nullable=False)
    email = Column(String(180), unique=True, nullable=False, index=True)
    nmr_id = Column(String(64), unique=True, nullable=True, index=True)
    hpr_id = Column(String(64), unique=True, nullable=True)
    specialty = Column(String(100), default="General / MBBS")
    nmr_verified = Column(Boolean, default=False)
    available_for_locum = Column(Boolean, default=False)
    cme_hours_annual = Column(Float, default=0.0)
    pubmed_count = Column(Integer, default=0)
    total_score = Column(Integer, default=0)
    tier = Column(String(40), default="Unverified")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    credentials = relationship("CredentialVault", back_populates="doctor", cascade="all, delete-orphan")
    procedures = relationship("ProcedureLog", back_populates="doctor", cascade="all, delete-orphan")
    alerts = relationship("MedAlert", back_populates="doctor", cascade="all, delete-orphan")


class CredentialVault(Base):
    __tablename__ = "credential_vault"

    id = Column(Integer, primary_key=True, index=True)
    doctor_id = Column(Integer, ForeignKey("doctor_profiles.id"), nullable=False, index=True)
    category = Column(String(50), nullable=False)  # emergency, compliance, academic, degree
    title = Column(String(140), nullable=False)
    issuer = Column(String(140), nullable=True)
    issued_on = Column(Date, nullable=True)
    expires_on = Column(Date, nullable=True)
    verified = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    doctor = relationship("DoctorProfile", back_populates="credentials")


class ProcedureLog(Base):
    __tablename__ = "procedure_logs"

    id = Column(Integer, primary_key=True, index=True)
    doctor_id = Column(Integer, ForeignKey("doctor_profiles.id"), nullable=False, index=True)
    procedure_name = Column(String(140), nullable=False)
    case_count = Column(Integer, default=1)
    qr_token = Column(String(64), unique=True, nullable=False)
    consultant_nmr = Column(String(64), nullable=True)
    qr_verified = Column(Boolean, default=False)
    logged_on = Column(Date, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    doctor = relationship("DoctorProfile", back_populates="procedures")


class MedAlert(Base):
    __tablename__ = "med_alerts"

    id = Column(Integer, primary_key=True, index=True)
    doctor_id = Column(Integer, ForeignKey("doctor_profiles.id"), nullable=False, index=True)
    alert_type = Column(String(50), nullable=False)  # expiry, gap_to_cme, bond_roi, locum
    title = Column(String(180), nullable=False)
    message = Column(Text, nullable=False)
    action_label = Column(String(80), nullable=True)
    is_read = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    doctor = relationship("DoctorProfile", back_populates="alerts")


class WaitlistSignup(Base):
    __tablename__ = "waitlist_signups"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(180), unique=True, nullable=False, index=True)
    reg_no = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


# --- MedLedger v2: Append-Only Clinical Event Ledger & Signed QR Rx ---


class DoctorSigningKey(Base):
    """90-day delegated Ed25519 leaf key anchored to a verified NMR/HPR doctor profile.
    Private key never leaves the doctor's device (Keychain / Keystore / WebCrypto)."""
    __tablename__ = "doctor_signing_keys"

    id = Column(Integer, primary_key=True, index=True)
    doctor_id = Column(Integer, ForeignKey("doctor_profiles.id"), nullable=False, index=True)
    facility_id = Column(String(64), nullable=True, index=True)
    key_id = Column(String(64), unique=True, nullable=False, index=True)
    public_key_b64 = Column(String(128), nullable=False)
    issuer_cert_sig = Column(String(128), nullable=True)
    active = Column(Boolean, default=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class ClinicalEvent(Base):
    """Immutable, hash-chained clinical ledger row ('Git for Health').
    Stores only blinded patient tokens, SHA-256 payload hashes, and DP-ready metadata."""
    __tablename__ = "clinical_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(36), unique=True, nullable=False, index=True)
    patient_token = Column(String(64), nullable=False, index=True)
    doctor_id = Column(Integer, ForeignKey("doctor_profiles.id"), nullable=False, index=True)
    facility_id = Column(String(64), nullable=True, index=True)
    key_id = Column(String(64), ForeignKey("doctor_signing_keys.key_id"), nullable=False)
    event_type = Column(String(32), nullable=False, index=True)
    consult_mode = Column(String(20), default="in_person", nullable=False)
    prev_event_hash = Column(String(64), nullable=True)
    payload_hash = Column(String(64), nullable=False, index=True)
    source_hash = Column(String(64), nullable=True)
    event_hash = Column(String(64), unique=True, nullable=False, index=True)
    signature_b64 = Column(String(128), nullable=False)
    codes_json = Column(Text, nullable=True)          # ICD-10 / SNOMED / RxNorm JSON array
    coding_summary = Column(String(120), nullable=True)
    cohort_bucket = Column(String(80), nullable=True, index=True)  # e.g. WB-PUR|2026-W51|18-39
    dp_eligible = Column(Boolean, default=False, nullable=False, index=True)
    issued_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class PrescriptionAnchor(Base):
    """Validity, Schedule class, nonce, and fill lock for a signed QR prescription."""
    __tablename__ = "prescription_anchors"

    id = Column(Integer, primary_key=True, index=True)
    event_hash = Column(String(64), ForeignKey("clinical_events.event_hash"), unique=True, nullable=False, index=True)
    schedule_class = Column(String(8), default="H", nullable=False, index=True)  # OTC, H, H1, X
    consult_mode = Column(String(20), default="in_person", nullable=False)
    nonce = Column(String(64), nullable=True, index=True)
    max_fills = Column(Integer, default=1, nullable=False)
    fills_used = Column(Integer, default=0, nullable=False)
    is_controlled = Column(Boolean, default=False, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)


class DispenseReceipt(Base):
    """Append-only statutory proof that a pharmacy filled a signed prescription."""
    __tablename__ = "dispense_receipts"

    id = Column(Integer, primary_key=True, index=True)
    event_hash = Column(String(64), ForeignKey("clinical_events.event_hash"), nullable=False, index=True)
    nonce = Column(String(64), nullable=True, index=True)
    pharmacy_id = Column(String(80), nullable=False, index=True)
    fill_number = Column(Integer, nullable=False)
    bearer_level = Column(String(24), default="APP_BOUND", nullable=False)  # APP_BOUND | BEARER_ATTESTED
    schedule_class = Column(String(8), default="H", nullable=False)
    dispensed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    receipt_hash = Column(String(64), unique=True, nullable=False)


class ConsentArtefact(Base):
    """Unbundled DPDP / ABDM consent records for care, K_rec escrow, and DP analytics."""
    __tablename__ = "consent_artefacts"

    id = Column(Integer, primary_key=True, index=True)
    consent_id = Column(String(36), unique=True, nullable=False, index=True)
    patient_token = Column(String(64), nullable=False, index=True)
    abdm_artefact_id = Column(String(80), nullable=True, index=True)
    purpose = Column(String(32), nullable=False, index=True)  # care | recovery | analytics
    scope_json = Column(Text, nullable=True)
    k_rec_wrap_ref = Column(String(128), nullable=True)
    granted_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class RevocationEntry(Base):
    """Monotonic revocation delta feed for offline pharmacy CRL synchronization."""
    __tablename__ = "revocations"

    delta_seq = Column(Integer, primary_key=True, autoincrement=True, index=True)
    target_type = Column(String(16), nullable=False, index=True)  # key | event | consent
    target_id = Column(String(80), nullable=False, index=True)
    reason_code = Column(String(48), nullable=False)
    effective_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ProvenanceFlag(Base):
    """Immutable fraud/collusion/velocity anomaly log (L10)."""
    __tablename__ = "provenance_flags"

    id = Column(Integer, primary_key=True, index=True)
    event_hash = Column(String(64), nullable=False, index=True)
    rule_code = Column(String(48), nullable=False, index=True)
    severity = Column(String(16), nullable=False)  # warn | high
    detail = Column(String(240), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class PodDeviceKey(Base):
    """Fleet-wide TOFU pinned ECDSA P-256 public key bound to a blinded pod token."""
    __tablename__ = "pod_device_keys"

    id = Column(Integer, primary_key=True, index=True)
    patient_token = Column(String(64), unique=True, nullable=False, index=True)
    pub_key_b64 = Column(String(180), nullable=False)
    pinned_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class PodCheckIn(Base):
    """Verified PREV Fitness QR check-in summary (zero raw PHI)."""
    __tablename__ = "pod_checkins"

    id = Column(Integer, primary_key=True, index=True)
    patient_token = Column(String(64), nullable=False, index=True)
    nonce = Column(String(64), unique=True, nullable=False, index=True)
    exp_epoch = Column(Integer, nullable=False)
    score = Column(Integer, nullable=False)
    tier = Column(String(24), nullable=False)
    bp_flag = Column(String(48), nullable=True)
    checked_in_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


# --- PREV Comply: Multi-Clinic Compliance Vault, BMW Logs & Hash-Chained Audit ---


class ClinicComplianceProfile(Base):
    """Per-clinic compliance configuration & tracked expiry dates."""
    __tablename__ = "clinic_compliance_profiles"

    clinic_id = Column(String(64), primary_key=True, index=True)
    clinic_name = Column(String(160), nullable=False, default="WB Outpatient Clinic")
    district = Column(String(64), nullable=False, default="Kolkata")
    jurisdiction = Column(String(16), nullable=False, default="IN-WB")
    performs_procedures = Column(Boolean, default=True, nullable=False)
    has_imaging = Column(Boolean, default=False, nullable=False)
    dispenses_h1_x = Column(Boolean, default=False, nullable=False)
    multi_doctor = Column(Boolean, default=False, nullable=False)
    document_expiries_json = Column(Text, nullable=False, default="{}")
    cbwtf_agreement_expiry = Column(String(16), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ComplianceDocument(Base):
    """Uploaded statutory certificate metadata (CE License, Form-III, CBWTF, Trade License)."""
    __tablename__ = "compliance_documents"

    id = Column(Integer, primary_key=True, index=True)
    clinic_id = Column(String(64), nullable=False, index=True)
    rule_id = Column(String(64), nullable=False, index=True)
    filename = Column(String(180), nullable=False)
    content_type = Column(String(80), nullable=False, default="application/octet-stream")
    sha256 = Column(String(64), nullable=False, index=True)
    size_bytes = Column(Integer, nullable=False, default=0)
    stored_path = Column(String(300), nullable=False)
    uploaded_by = Column(String(80), nullable=False, default="clinic_admin")
    uploaded_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class BMWLogRecord(Base):
    """Persisted WBPCB Bio-Medical Waste daily pickup/weight record."""
    __tablename__ = "bmw_log_records"

    id = Column(Integer, primary_key=True, index=True)
    clinic_id = Column(String(64), nullable=False, index=True)
    log_date = Column(String(10), nullable=False, index=True)  # YYYY-MM-DD
    yellow_kg = Column(Float, nullable=False, default=0.0)
    red_kg = Column(Float, nullable=False, default=0.0)
    white_kg = Column(Float, nullable=False, default=0.0)
    blue_kg = Column(Float, nullable=False, default=0.0)
    storage_hours = Column(Float, nullable=False, default=0.0)
    cbwtf_receipt_ref = Column(String(64), nullable=True)
    actor_id = Column(String(80), nullable=False, default="desk_operator")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ComplianceAuditEntry(Base):
    """Append-only, SHA-256 hash-chained per-clinic compliance audit ledger."""
    __tablename__ = "compliance_audit_entries"

    id = Column(Integer, primary_key=True, index=True)
    clinic_id = Column(String(64), nullable=False, index=True)
    seq = Column(Integer, nullable=False, index=True)
    timestamp_utc = Column(String(48), nullable=False)
    actor_id = Column(String(80), nullable=False)
    event_type = Column(String(64), nullable=False, index=True)
    rule_id = Column(String(64), nullable=True, index=True)
    payload_sha256 = Column(String(64), nullable=False)
    prev_hash = Column(String(64), nullable=False)
    event_hash = Column(String(64), unique=True, nullable=False, index=True)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
