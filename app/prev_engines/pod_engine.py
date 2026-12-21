from __future__ import annotations
import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class PodVitalsInput:
    systolic_bp: Optional[int] = None
    diastolic_bp: Optional[int] = None
    heart_rate_bpm: Optional[int] = None
    spo2_percent: Optional[float] = None
    height_cm: Optional[float] = None
    weight_kg: Optional[float] = None
    waist_cm: Optional[float] = None
    glucose_mg_dl: Optional[float] = None
    fasting: bool = True


def classify_bp(sys_bp: int, dia_bp: int) -> tuple[str, bool]:
    if sys_bp >= 180 or dia_bp >= 120:
        return "Urgent — Seek Immediate Care", True
    if sys_bp >= 140 or dia_bp >= 90:
        return "Stage 2 Hypertension", False
    if sys_bp >= 130 or dia_bp >= 80:
        return "Stage 1 Hypertension", False
    if sys_bp >= 120 and dia_bp < 80:
        return "Elevated", False
    return "Optimal", False


def bp_flag_code(sys_bp: Optional[int], dia_bp: Optional[int]) -> str:
    if sys_bp is None or dia_bp is None:
        return "none"
    if sys_bp >= 180 or dia_bp >= 120:
        return "urgent"
    if sys_bp >= 140 or dia_bp >= 90:
        return "stage2"
    if sys_bp >= 130 or dia_bp >= 80:
        return "stage1"
    if sys_bp >= 120 and dia_bp < 80:
        return "elevated"
    return "none"


def compute_bmi_asian(height_cm: float, weight_kg: float) -> tuple[float, str]:
    if height_cm <= 0 or weight_kg <= 0:
        raise ValueError("Height and weight must be positive.")
    m = height_cm / 100.0
    bmi = round(weight_kg / (m * m), 1)
    if bmi < 18.5:
        cat = "Underweight"
    elif bmi < 23.0:
        cat = "Optimal (Asian-Indian)"
    elif bmi < 25.0:
        cat = "Overweight (Asian-Indian)"
    else:
        cat = "Obese (Asian-Indian)"
    return bmi, cat


def compute_whtr(waist_cm: float, height_cm: float) -> tuple[float, str]:
    if waist_cm <= 0 or height_cm <= 0:
        raise ValueError("Waist and height must be positive.")
    ratio = round(waist_cm / height_cm, 2)
    label = "Optimal (<0.50)" if ratio < 0.50 else "Elevated Central Risk (>=0.50)"
    return ratio, label


def evaluate_pod_session(data: PodVitalsInput, pod_id: str = "POD-PRL-01") -> Dict:
    flags: List[str] = []
    urgent = False
    summary: Dict = {
        "pod_id": pod_id,
        "timestamp_ms": int(time.time() * 1000),
        "raw_phi_stored": False,
        "bp_flag": bp_flag_code(data.systolic_bp, data.diastolic_bp),
    }

    if data.systolic_bp is not None and data.diastolic_bp is not None:
        bp_label, is_urgent = classify_bp(data.systolic_bp, data.diastolic_bp)
        summary["bp"] = {"systolic": data.systolic_bp, "diastolic": data.diastolic_bp, "status": bp_label}
        if is_urgent:
            urgent = True
            flags.append("Urgent BP >=180/120 mmHg")
        elif bp_label != "Optimal":
            flags.append(f"BP: {bp_label}")

    if data.heart_rate_bpm is not None:
        summary["heart_rate_bpm"] = data.heart_rate_bpm
    if data.spo2_percent is not None:
        summary["spo2_percent"] = data.spo2_percent
        if data.spo2_percent < 94.0:
            urgent = True
            flags.append("Low SpO2 (<94%) — Immediate Clinical Review")

    if data.height_cm is not None and data.weight_kg is not None:
        bmi, bmi_cat = compute_bmi_asian(data.height_cm, data.weight_kg)
        summary["bmi"] = {"value": bmi, "category": bmi_cat}
        if bmi >= 23.0:
            flags.append(f"BMI: {bmi_cat}")

    if data.waist_cm is not None and data.height_cm is not None:
        whtr, whtr_cat = compute_whtr(data.waist_cm, data.height_cm)
        summary["whtr"] = {"value": whtr, "category": whtr_cat}
        if whtr >= 0.50:
            flags.append("WHtR >=0.50")

    if data.glucose_mg_dl is not None:
        if data.fasting:
            g_status = "Optimal" if data.glucose_mg_dl < 100 else ("Prediabetes Range" if data.glucose_mg_dl < 126 else "Elevated — MD Review")
        else:
            g_status = "Optimal" if data.glucose_mg_dl < 140 else ("Borderline" if data.glucose_mg_dl < 200 else "Elevated — MD Review")
        summary["glucose"] = {"mg_dl": data.glucose_mg_dl, "fasting": data.fasting, "status": g_status}
        if g_status != "Optimal":
            flags.append(f"Glucose: {g_status}")

    summary["urgent_alert"] = urgent
    summary["flags"] = flags
    return summary


def build_v3_canonical(
    date_str: str,
    score: int,
    tier: str,
    steps_ok: bool,
    active_ok: bool,
    sleep_ok: bool,
    bp_flag: str,
    exp: int,
    nonce: str,
) -> str:
    """Exact canonical string verified by prev-doc POST /api/pod/checkin."""
    return (
        f"v3|{date_str}|{score}|{tier}|"
        f"{str(steps_ok).lower()}|{str(active_ok).lower()}|{str(sleep_ok).lower()}|"
        f"{bp_flag or 'none'}|{exp}|{nonce}"
    )


def build_handoff_token(session_summary: Dict, ttl_seconds: int = 900) -> Dict:
    now_sec = int(time.time())
    exp = now_sec + max(60, ttl_seconds)
    nonce = secrets.token_hex(8)
    bp_flag = session_summary.get("bp_flag", "none")
    date_str = time.strftime("%Y-%m-%d", time.gmtime(now_sec))
    canonical = build_v3_canonical(
        date_str=date_str,
        score=0,
        tier="pod",
        steps_ok=False,
        active_ok=False,
        sleep_ok=False,
        bp_flag=bp_flag,
        exp=exp,
        nonce=nonce,
    )
    envelope = {"v": 3, "exp": exp, "nonce": nonce, "bp_flag": bp_flag, "payload": session_summary}
    raw = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
    checksum = hashlib.sha256(raw).hexdigest()[:12]
    encoded = base64.urlsafe_b64encode(raw).decode("ascii")
    return {
        "protocol": "MedLedger-QR-v3",
        "exp": exp,
        "nonce": nonce,
        "bp_flag": bp_flag,
        "canonical": canonical,
        "checksum": checksum,
        "token": f"prev://pod/v3/{encoded}",
    }


def to_fhir_bundle(session_summary: Dict) -> Dict:
    entries = []
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(session_summary["timestamp_ms"] / 1000))

    def add_obs(code: str, display: str, value: float, unit: str):
        entries.append({
            "resource": {
                "resourceType": "Observation",
                "status": "final",
                "effectiveDateTime": ts,
                "code": {"coding": [{"system": "http://loinc.org", "code": code, "display": display}]},
                "valueQuantity": {"value": value, "unit": unit},
            }
        })

    if "bp" in session_summary:
        add_obs("8480-6", "Systolic BP", session_summary["bp"]["systolic"], "mmHg")
        add_obs("8462-4", "Diastolic BP", session_summary["bp"]["diastolic"], "mmHg")
    if "heart_rate_bpm" in session_summary:
        add_obs("8867-4", "Heart rate", session_summary["heart_rate_bpm"], "/min")
    if "spo2_percent" in session_summary:
        add_obs("2708-6", "SpO2", session_summary["spo2_percent"], "%")
    if "bmi" in session_summary:
        add_obs("39156-5", "BMI", session_summary["bmi"]["value"], "kg/m2")
    if "glucose" in session_summary:
        add_obs("1558-6" if session_summary["glucose"]["fasting"] else "2345-7", "Blood glucose", session_summary["glucose"]["mg_dl"], "mg/dL")

    return {"resourceType": "Bundle", "type": "collection", "entry": entries}
