from __future__ import annotations
import re
from typing import Dict, List, Set


def egfr_ckd_epi_2021(creatinine_mg_dl: float, age: int, sex: str) -> float:
    if creatinine_mg_dl <= 0 or age <= 0:
        raise ValueError("Creatinine and age must be positive.")
    s = sex.lower().strip()
    is_female = s.startswith("f")
    kappa = 0.7 if is_female else 0.9
    alpha = -0.241 if is_female else -0.302
    ratio = creatinine_mg_dl / kappa
    egfr = 142.0 * (min(ratio, 1.0) ** alpha) * (max(ratio, 1.0) ** -1.200) * (0.9938 ** age)
    if is_female:
        egfr *= 1.012
    return round(egfr, 1)


RENAL_RULES = {
    "metformin": (30, 45, "Avoid if eGFR <30; do not initiate if 30–44 and reassess dose."),
    "nitrofurantoin": (30, 30, "Avoid if eGFR <30 due to reduced urinary efficacy & toxicity risk."),
    "ibuprofen": (30, 60, "Avoid NSAIDs in CKD / eGFR <60 where possible; risk of AKI."),
    "naproxen": (30, 60, "Avoid NSAIDs in CKD / eGFR <60 where possible; risk of AKI."),
    "diclofenac": (30, 60, "Avoid NSAIDs in CKD / eGFR <60 where possible; risk of AKI."),
    "gabapentin": (60, 60, "Reduce dose proportionally when eGFR <60."),
    "atenolol": (35, 35, "Reduce dose or extend interval when eGFR <35."),
}

INTERACTIONS = [
    ({"warfarin", "ibuprofen"}, "Major", "Increased bleeding risk — avoid concurrent NSAID with warfarin."),
    ({"warfarin", "naproxen"}, "Major", "Increased bleeding risk — avoid concurrent NSAID with warfarin."),
    ({"warfarin", "aspirin"}, "Major", "Additive bleeding risk unless specifically indicated."),
    ({"aspirin", "ibuprofen"}, "Moderate", "Ibuprofen may blunt aspirin antiplatelet effect — separate dosing or use alternative."),
    ({"sildenafil", "nitroglycerin"}, "Contraindicated", "Severe hypotension risk — do not co-prescribe."),
    ({"lisinopril", "spironolactone"}, "Moderate", "Hyperkalemia risk — monitor serum potassium & creatinine."),
    ({"ramipril", "spironolactone"}, "Moderate", "Hyperkalemia risk — monitor serum potassium & creatinine."),
    ({"telmisartan", "spironolactone"}, "Moderate", "Hyperkalemia risk — monitor serum potassium & creatinine."),
    ({"clarithromycin", "simvastatin"}, "Contraindicated", "Rhabdomyolysis risk — hold or switch statin."),
    ({"azithromycin", "ciprofloxacin"}, "Major", "Additive QTc prolongation risk — consider alternative antibiotic."),
]

ACE_ARB = {"lisinopril", "ramipril", "enalapril", "telmisartan", "losartan", "olmesartan", "valsartan"}
DIURETICS = {"hydrochlorothiazide", "chlorthalidone", "furosemide", "torsemide", "spironolactone"}
NSAIDS = {"ibuprofen", "naproxen", "diclofenac", "mefenamic", "aceclofenac", "ketorolac"}

# Prefix/brand mapping supporting fixed-dose combinations (FDCs).
GENERIC_PREFIXES = [
    ("glycomet gp", ["metformin", "glimepiride"]),
    ("glycomet trio", ["metformin", "glimepiride", "voglibose"]),
    ("glycomet", ["metformin"]),
    ("telma h", ["telmisartan", "hydrochlorothiazide"]),
    ("telma am", ["telmisartan", "amlodipine"]),
    ("telma", ["telmisartan"]),
    ("pan d", ["pantoprazole", "domperidone"]),
    ("ecosprin av", ["aspirin", "atorvastatin"]),
    ("ecosprin", ["aspirin"]),
    ("dolo", ["paracetamol"]),
    ("crocin", ["paracetamol"]),
    ("atorva", ["atorvastatin"]),
    ("brufen", ["ibuprofen"]),
    ("combiflam", ["ibuprofen", "paracetamol"]),
    ("zerodol p", ["aceclofenac", "paracetamol"]),
    ("zerodol", ["aceclofenac"]),
]


def _expand_salts(raw_med: str) -> tuple[List[str], Optional[str]]:
    low = re.sub(r"\s+", " ", raw_med.lower().strip())
    # Explicit FDC notation like "metformin + glimepiride" or "amoxicillin/clavulanate"
    if "+" in low or "/" in low:
        parts = [re.sub(r"\b\d+\s*(?:mg|mcg|g|ml|tab|tabs|tablet|cap)?\b", "", p).strip() for p in re.split(r"[+/]", low)]
        salts = [p.split()[0] for p in parts if p]
        return salts, " + ".join(salts) if salts else None

    for prefix, salts in GENERIC_PREFIXES:
        if low.startswith(prefix):
            return list(salts), " + ".join(salts)

    cleaned = re.sub(r"\b\d+\s*(?:mg|mcg|g|ml|tab|tabs|tablet|cap)?\b", "", low).strip()
    token = cleaned.split()[0] if cleaned else low.split()[0]
    return [token], None


def review_prescription(meds: List[str], egfr: float | None = None) -> Dict:
    med_set: Set[str] = set()
    generic_suggestions: Dict[str, str] = {}
    for m in meds:
        if not m or not m.strip():
            continue
        salts, suggestion = _expand_salts(m)
        med_set.update(salts)
        if suggestion:
            generic_suggestions[m] = suggestion

    interactions = [
        {"pair": sorted(list(pair)), "severity": sev, "note": note}
        for pair, sev, note in INTERACTIONS
        if pair.issubset(med_set)
    ]

    # Triple Whammy AKI check: ACEi/ARB + diuretic + NSAID
    if (med_set & ACE_ARB) and (med_set & DIURETICS) and (med_set & NSAIDS):
        interactions.append({
            "pair": sorted(list((med_set & ACE_ARB) | (med_set & DIURETICS) | (med_set & NSAIDS))),
            "severity": "Major",
            "note": "Triple Whammy AKI risk (ACEi/ARB + diuretic + NSAID) — avoid NSAID and monitor creatinine.",
        })

    renal_flags = []
    if egfr is not None:
        if egfr <= 0:
            raise ValueError("eGFR must be positive.")
        for med in sorted(med_set):
            if med in RENAL_RULES:
                avoid_t, caution_t, note = RENAL_RULES[med]
                if egfr < avoid_t or egfr < caution_t:
                    level = "Avoid" if egfr < avoid_t else "Caution"
                    renal_flags.append({"drug": med, "level": level, "egfr": egfr, "note": note})

    return {
        "normalized_salts": sorted(list(med_set)),
        "generic_suggestions": generic_suggestions,
        "interactions": interactions,
        "renal_flags": renal_flags,
    }
