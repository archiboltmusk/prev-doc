from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api/prev", tags=["PREV Engines"])

_MEDICAL_ROOT = Path(__file__).resolve().parent.parent.parent


def _load_sibling(repo_dir: str, module_file: str):
    path = _MEDICAL_ROOT / repo_dir / module_file
    if not path.is_file():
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


class LabParseIn(BaseModel):
    text: str


class RxReviewIn(BaseModel):
    meds: List[str]
    egfr: Optional[float] = None
    creatinine_mg_dl: Optional[float] = None
    age: Optional[int] = None
    sex: Optional[str] = None


class ScreeningsIn(BaseModel):
    age: int
    last_logged_days: Dict[str, int] = {}
    has_diabetes_risk: bool = False


class AdvisoryIn(BaseModel):
    temp_c: float
    humidity_pct: float
    aqi: int
    monsoon_season: bool = False
    city: str = "Purulia"


class CMECreditIn(BaseModel):
    title: str
    hours: float
    category: str = "General"


class CMESummaryIn(BaseModel):
    credits: List[CMECreditIn]
    required_hours: float = 30.0


@router.get("/status")
def prev_engines_status():
    return {
        "prev_pod": (_MEDICAL_ROOT / "prev-pod" / "pod_engine.py").is_file(),
        "prev_lab": (_MEDICAL_ROOT / "prev-lab" / "prev_lab.py").is_file(),
        "prev_rx": (_MEDICAL_ROOT / "prev-rx" / "prev_rx.py").is_file(),
        "prev_care": (_MEDICAL_ROOT / "prev-care" / "prev_care.py").is_file(),
        "prev_cme": (_MEDICAL_ROOT / "prev-cme" / "prev_cme.py").is_file(),
        "raw_phi_stored": False,
    }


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
    egfr = payload.egfr
    if egfr is None and payload.creatinine_mg_dl and payload.age and payload.sex:
        egfr = mod.egfr_ckd_epi_2021(payload.creatinine_mg_dl, payload.age, payload.sex)
    result = mod.review_prescription(payload.meds, egfr=egfr)
    result["egfr_used"] = egfr
    return result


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
