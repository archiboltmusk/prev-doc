from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/prev", tags=["PREV Engines"])

_MEDICAL_ROOT = Path(__file__).resolve().parent.parent.parent
_VENDORED_ROOT = Path(__file__).resolve().parent / "prev_engines"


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


@router.get("/status")
def prev_engines_status():
    return {
        "prev_pod": _resolve_engine_path("prev-pod", "pod_engine.py") is not None,
        "prev_lab": _resolve_engine_path("prev-lab", "prev_lab.py") is not None,
        "prev_rx": _resolve_engine_path("prev-rx", "prev_rx.py") is not None,
        "prev_care": _resolve_engine_path("prev-care", "prev_care.py") is not None,
        "prev_cme": _resolve_engine_path("prev-cme", "prev_cme.py") is not None,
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
