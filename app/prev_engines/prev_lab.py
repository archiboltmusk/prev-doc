from __future__ import annotations
import math
import re
import time
from dataclasses import dataclass
from typing import Dict, List, Optional


MARKER_PATTERNS = {
    "HbA1c": (r"\bhba1c\b|glycated\s+hemoglobin", "%", (3.5, 18.0), None),
    "LDL": (r"\bldl(?:\s+cholesterol)?\b", "mg/dL", (20.0, 400.0), 38.67),
    "HDL": (r"\bhdl(?:\s+cholesterol)?\b", "mg/dL", (10.0, 150.0), 38.67),
    "Triglycerides": (r"\btriglycerides?\b|\btg\b", "mg/dL", (20.0, 2000.0), 88.57),
    "Total Cholesterol": (r"total\s+cholesterol", "mg/dL", (80.0, 600.0), 38.67),
    "TSH": (r"\btsh\b", "mIU/L", (0.01, 100.0), None),
    "Creatinine": (r"\bcreatinine\b", "mg/dL", (0.2, 20.0), None),
    "Vitamin D": (r"vitamin\s*d|25[-\s]?oh", "ng/mL", (4.0, 200.0), None),
    "Fasting Glucose": (r"fasting\s+(?:blood\s+)?glucose|\bfbs\b", "mg/dL", (30.0, 600.0), 18.0182),
}


@dataclass
class ParsedMarker:
    name: str
    value: float
    unit: str
    source_line: str
    converted_from: Optional[str] = None


def _strip_reference_noise(line: str) -> str:
    # Remove parenthetical reference ranges, e.g. "(Ref <5.7)" or "(100-129)".
    cleaned = re.sub(r"\([^)]*(?:ref|range|\d+\s*[-–]\s*\d+|[<>]=?\s*\d)[^)]*\)", " ", line, flags=re.IGNORECASE)
    # Remove inline "Ref ..." tails like "Ref <5.7" or "Reference: 70-99".
    cleaned = re.sub(r"\bref(?:erence)?\b[:\s]*[<>≤≥]?\s*\d+(?:\.\d+)?(?:\s*[-–]\s*\d+(?:\.\d+)?)?", " ", cleaned, flags=re.IGNORECASE)
    # Remove standalone comparator thresholds like "<5.7" or ">=60".
    cleaned = re.sub(r"[<>≤≥]=?\s*\d+(?:\.\d+)?", " ", cleaned)
    # Remove standalone dash ranges like "70-99" or "0.4–4.0".
    cleaned = re.sub(r"\b\d+(?:\.\d+)?\s*[-–]\s*\d+(?:\.\d+)?\b", " ", cleaned)
    return cleaned


def parse_lab_text(text: str) -> List[ParsedMarker]:
    found: List[ParsedMarker] = []
    seen = set()
    for line in text.splitlines():
        raw_line = line.strip()
        if not raw_line:
            continue
        low_raw = raw_line.lower()
        cleaned = _strip_reference_noise(raw_line)
        low_clean = cleaned.lower()
        for name, (pat, unit, (lo, hi), mmol_factor) in MARKER_PATTERNS.items():
            if name in seen:
                continue
            if not re.search(pat, low_raw):
                continue

            is_mmol = bool(mmol_factor and re.search(r"\bmmol\s*/\s*l\b", low_clean))
            # Strip marker keyword before number scan so "HbA1c" / "25-OH" digits aren't picked up.
            scan_target = re.sub(pat, " ", cleaned, count=1, flags=re.IGNORECASE)
            nums = re.findall(r"(?<![A-Za-z])\d+(?:\.\d+)?", scan_target)
            for raw_num in nums:
                val = float(raw_num)
                converted_from = None
                if is_mmol and mmol_factor:
                    if 0.5 <= val <= 40.0:
                        val = round(val * mmol_factor, 1)
                        converted_from = "mmol/L"
                    else:
                        continue
                if lo <= val <= hi:
                    found.append(
                        ParsedMarker(
                            name=name,
                            value=val,
                            unit=unit,
                            source_line=raw_line,
                            converted_from=converted_from,
                        )
                    )
                    seen.add(name)
                    break
    return found


def cardiometabolic_ratios(values: Dict[str, float]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    tg = values.get("Triglycerides")
    hdl = values.get("HDL")
    tc = values.get("Total Cholesterol")
    glu = values.get("Fasting Glucose")

    if tg and hdl and hdl > 0:
        ratio = round(tg / hdl, 2)
        tier = "Optimal" if ratio < 2.0 else ("Borderline" if ratio < 3.0 else "Elevated")
        out["TG/HDL"] = {"value": ratio, "tier": tier, "optimal": "<2.0"}
    if tg and glu and tg > 0 and glu > 0:
        tyg = round(math.log((tg * glu) / 2.0), 2)
        tier = "Optimal" if tyg < 8.5 else ("Borderline" if tyg < 8.9 else "Elevated")
        out["TyG Index"] = {"value": tyg, "tier": tier, "optimal": "<8.5"}
    if tc is not None and hdl is not None and tc >= hdl:
        non_hdl = round(tc - hdl, 1)
        tier = "Optimal" if non_hdl < 130 else ("Borderline" if non_hdl < 160 else "Elevated")
        out["Non-HDL"] = {"value": non_hdl, "tier": tier, "optimal": "<130 mg/dL"}
    if tc and hdl and hdl > 0:
        tc_hdl = round(tc / hdl, 2)
        tier = "Optimal" if tc_hdl < 3.5 else ("Borderline" if tc_hdl < 4.5 else "Elevated")
        out["TC/HDL"] = {"value": tc_hdl, "tier": tier, "optimal": "<3.5"}
    return out


def to_fhir_bundle(markers: List[ParsedMarker]) -> Dict:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {
        "resourceType": "Bundle",
        "type": "collection",
        "entry": [
            {
                "resource": {
                    "resourceType": "Observation",
                    "status": "final",
                    "effectiveDateTime": ts,
                    "code": {"text": m.name},
                    "valueQuantity": {"value": m.value, "unit": m.unit},
                }
            }
            for m in markers
        ],
    }
