from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


DISCLAIMER = (
    "Educational rehab & household nutrition decision-support aid only — not a medical diagnosis. "
    "Consult a qualified physician or physiotherapist for acute injuries, red flags, or chronic disease."
)

# --- 1. Symptom-Gated Injury Rehab & Return-to-Sport Protocols (#3 Moat) ---

REHAB_PROTOCOLS: Dict[str, Dict[str, Any]] = {
    "shin_splints": {
        "protocol_id": "shin_splints",
        "version": "1.0",
        "title": "Medial Tibial Stress / Shin Splints",
        "target_region": "Lower Leg",
        "red_flags": ["focal_pinpoint_bone_pain", "rest_or_night_pain", "swelling_or_warmth", "unable_to_hop"],
        "phases": [
            {"phase": 1, "name": "Calm & Isometric Load", "focus": "Seated/standing calf isometrics, cross-train (cycling/swim), pause impact running."},
            {"phase": 2, "name": "Heavy Slow Calf Strength", "focus": "Straight-knee & bent-knee calf raises, soleus loading, tibialis raises."},
            {"phase": 3, "name": "Elastic / Hop Progression", "focus": "Low-amplitude pogo hops, skip drills, walk-jog intervals on flat surface."},
            {"phase": 4, "name": "Return to Running", "focus": "Gradual 10%/week volume ramp with alternate-day impact spacing."},
        ],
    },
    "patellar_tendinopathy": {
        "protocol_id": "patellar_tendinopathy",
        "version": "1.0",
        "title": "Patellar Tendinopathy (Jumper's Knee)",
        "target_region": "Knee",
        "red_flags": ["joint_locking_or_giving_way", "significant_effusion", "acute_pop_injury"],
        "phases": [
            {"phase": 1, "name": "Analgesic Isometrics", "focus": "Spanish squats or wall-sit holds (5 x 45s) at ~70% effort."},
            {"phase": 2, "name": "Slow Heavy Resistance", "focus": "Tempo split squats, leg press, step-downs (3s down / 3s up)."},
            {"phase": 3, "name": "Energy Storage & Plyos", "focus": "Split jumps, drop landings, controlled acceleration drills."},
            {"phase": 4, "name": "Return to Sport", "focus": "Full-speed cutting/jumping with 24h pain-monitoring gate."},
        ],
    },
    "lower_back_flare": {
        "protocol_id": "lower_back_flare",
        "version": "1.0",
        "title": "Mechanical Lower-Back Flare",
        "target_region": "Lumbar Spine",
        "red_flags": ["saddle_numbness_or_bladder_change", "progressive_leg_weakness", "fever_or_unexplained_weight_loss", "pain_below_knee"],
        "phases": [
            {"phase": 1, "name": "Settle & Walk", "focus": "Short frequent flat walks, gentle pelvic tilts, avoid painful end-range loading."},
            {"phase": 2, "name": "Trunk Endurance", "focus": "McGill Big-3 (curl-up, side plank, bird-dog), hip-hinge patterning."},
            {"phase": 3, "name": "Loaded Hinge & Carry", "focus": "Goblet squats, suitcase carries, light Romanian deadlifts."},
            {"phase": 4, "name": "Full Capacity Return", "focus": "Progressive barbell/dynamic loading with pain-stability tracking."},
        ],
    },
    "rotator_cuff": {
        "protocol_id": "rotator_cuff",
        "version": "1.0",
        "title": "Rotator Cuff / Subacromial Pain",
        "target_region": "Shoulder",
        "red_flags": ["acute_trauma_drop_arm", "severe_night_pain", "visible_deformity_or_fever"],
        "phases": [
            {"phase": 1, "name": "Calm & Isometric Cuff", "focus": "Pain-free external rotation isometrics, scapular setting, thoracic mobility."},
            {"phase": 2, "name": "Progressive ER & Scaption", "focus": "Side-lying ER, band face-pulls, light scaption raises below pinch angle."},
            {"phase": 3, "name": "Overhead Strength", "focus": "Landmine press, bottoms-up kettlebell carry, slow eccentric lowers."},
            {"phase": 4, "name": "Return to Overhead Sport", "focus": "Gradual overhead volume/velocity ramp."},
        ],
    },
}


def list_rehab_protocols() -> List[Dict[str, Any]]:
    return list(REHAB_PROTOCOLS.values())


def evaluate_rehab_checkin(
    protocol_id: str,
    current_phase: int,
    pain_during: int,
    pain_next_morning: int,
    stiffness_worse_24h: bool = False,
    red_flags_present: Optional[List[str]] = None,
    completed_sessions_in_phase: int = 0,
) -> Dict[str, Any]:
    """Symptom-gated rehab decision engine (traffic-light progression rule)."""
    if protocol_id not in REHAB_PROTOCOLS:
        raise ValueError(f"Unknown protocol_id '{protocol_id}'. Options: {sorted(REHAB_PROTOCOLS)}")
    if not (1 <= current_phase <= 4):
        raise ValueError("current_phase must be between 1 and 4.")
    if not (0 <= pain_during <= 10) or not (0 <= pain_next_morning <= 10):
        raise ValueError("Pain scores must be between 0 and 10.")

    proto = REHAB_PROTOCOLS[protocol_id]
    flags = [f for f in (red_flags_present or []) if f]

    if flags:
        return {
            "protocol_id": protocol_id,
            "protocol_title": proto["title"],
            "decision": "refer",
            "traffic_light": "red",
            "current_phase": current_phase,
            "recommended_phase": 1,
            "reason": f"Red flag(s) reported ({', '.join(flags)}). Pause loading and seek in-person clinical evaluation.",
            "next_focus": "Stop aggravating exercises and book a physician / physio assessment.",
            "disclaimer": DISCLAIMER,
        }

    # Evidence-informed Silbernagel-style tendon/load pain monitoring:
    # 0–3 stable = green (safe to hold/advance); 4–5 = amber (hold/modify); >=6 or worse 24h = red (deload)
    if pain_during >= 6 or pain_next_morning >= 6:
        rec_phase = max(1, current_phase - 1)
        decision, light = "deload", "red"
        reason = "Pain spiked >=6/10 during or the morning after. Step back load temporarily."
    elif pain_during >= 4 or pain_next_morning >= 4 or stiffness_worse_24h or pain_next_morning > pain_during + 1:
        rec_phase = current_phase
        decision, light = "hold", "amber"
        reason = "Moderate symptom flare or 24h stiffness increase. Hold current phase and reduce volume by ~25%."
    elif completed_sessions_in_phase >= 3 and current_phase < 4:
        rec_phase = current_phase + 1
        decision, light = "advance", "green"
        reason = "Pain stayed <=3/10 with stable 24h response across 3+ sessions. Safe to advance."
    else:
        rec_phase = current_phase
        decision, light = "continue", "green"
        reason = "Symptoms well tolerated (<=3/10). Complete remaining sessions in this phase before advancing."

    next_phase_info = proto["phases"][rec_phase - 1]
    return {
        "protocol_id": protocol_id,
        "protocol_title": proto["title"],
        "decision": decision,
        "traffic_light": light,
        "current_phase": current_phase,
        "recommended_phase": rec_phase,
        "recommended_phase_name": next_phase_info["name"],
        "next_focus": next_phase_info["focus"],
        "reason": reason,
        "disclaimer": DISCLAIMER,
    }


# --- 2. Regional Indian / Bengali Household-Food Nutrition Engine (#2 Moat) ---

# Macros per standard household serving (cooked/ready-to-eat basis where applicable)
HOUSEHOLD_FOODS: List[Dict[str, Any]] = [
    {"id": "sattu_drink", "name": "Sattu (Chana, dry)", "serving": "3 tbsp (50g)", "kcal": 195, "protein_g": 11.5, "carbs_g": 28.0, "fat_g": 3.2, "veg": True, "region": "East India"},
    {"id": "paneer_cooked", "name": "Paneer (low oil bhurji/cube)", "serving": "100g", "kcal": 265, "protein_g": 18.0, "carbs_g": 3.5, "fat_g": 20.0, "veg": True, "region": "Pan-India"},
    {"id": "hung_curd", "name": "Hung Curd / Thick Dahi", "serving": "1 katori (150g)", "kcal": 135, "protein_g": 11.0, "carbs_g": 7.0, "fat_g": 6.5, "veg": True, "region": "Pan-India"},
    {"id": "boiled_egg", "name": "Whole Boiled Egg", "serving": "2 eggs", "kcal": 144, "protein_g": 12.6, "carbs_g": 1.0, "fat_g": 9.8, "veg": False, "region": "Pan-India"},
    {"id": "egg_whites", "name": "Egg Whites (boiled)", "serving": "4 whites", "kcal": 68, "protein_g": 14.4, "carbs_g": 1.0, "fat_g": 0.2, "veg": False, "region": "Pan-India"},
    {"id": "soya_chunks", "name": "Soya Chunks (boiled, squeezed)", "serving": "50g dry equiv.", "kcal": 172, "protein_g": 26.0, "carbs_g": 16.5, "fat_g": 0.3, "veg": True, "region": "Pan-India"},
    {"id": "moong_dal", "name": "Moong / Masoor Dal (cooked)", "serving": "1 katori (200g)", "kcal": 180, "protein_g": 11.5, "carbs_g": 27.0, "fat_g": 2.5, "veg": True, "region": "East India"},
    {"id": "chana_boiled", "name": "Kala Chana / Chickpeas (boiled)", "serving": "1 katori (150g)", "kcal": 210, "protein_g": 11.0, "carbs_g": 35.0, "fat_g": 3.0, "veg": True, "region": "Pan-India"},
    {"id": "rohu_fish_jhol", "name": "Rohu / Katla Machher Jhol (light oil)", "serving": "2 pcs (~140g fish)", "kcal": 245, "protein_g": 24.5, "carbs_g": 4.0, "fat_g": 14.0, "veg": False, "region": "Bengal"},
    {"id": "chicken_curry", "name": "Home Chicken Curry (light oil)", "serving": "1 bowl (~150g meat)", "kcal": 270, "protein_g": 31.0, "carbs_g": 5.0, "fat_g": 13.5, "veg": False, "region": "Pan-India"},
    {"id": "khichdi_moong", "name": "Bengali Moong Khichdi (light ghee)", "serving": "1 bowl (250g)", "kcal": 265, "protein_g": 9.5, "carbs_g": 42.0, "fat_g": 6.0, "veg": True, "region": "Bengal"},
    {"id": "roti_wheat", "name": "Atta Roti / Chapati (no ghee)", "serving": "2 medium (70g)", "kcal": 210, "protein_g": 7.0, "carbs_g": 40.0, "fat_g": 2.2, "veg": True, "region": "Pan-India"},
    {"id": "steamed_rice", "name": "Steamed Rice (cooked)", "serving": "1 katori (150g)", "kcal": 195, "protein_g": 4.0, "carbs_g": 42.0, "fat_g": 0.5, "veg": True, "region": "East India"},
    {"id": "poha_peanuts", "name": "Chire / Poha with roasted peanuts", "serving": "1 plate (180g)", "kcal": 250, "protein_g": 6.5, "carbs_g": 40.0, "fat_g": 7.0, "veg": True, "region": "East India"},
    {"id": "mustard_oil", "name": "Mustard Oil (cooking absorption)", "serving": "1 tbsp (14g)", "kcal": 124, "protein_g": 0.0, "carbs_g": 0.0, "fat_g": 14.0, "veg": True, "region": "Bengal"},
    {"id": "banana", "name": "Banana (medium)", "serving": "1 fruit (100g)", "kcal": 89, "protein_g": 1.1, "carbs_g": 22.8, "fat_g": 0.3, "veg": True, "region": "Pan-India"},
    {"id": "peanut_butter", "name": "Peanut Butter (unsweetened)", "serving": "1 tbsp (16g)", "kcal": 95, "protein_g": 4.0, "carbs_g": 3.0, "fat_g": 8.0, "veg": True, "region": "Pan-India"},
    {"id": "milk_toned", "name": "Toned Milk", "serving": "1 glass (250ml)", "kcal": 150, "protein_g": 7.8, "carbs_g": 12.0, "fat_g": 7.5, "veg": True, "region": "Pan-India"},
]

_FOOD_BY_ID: Dict[str, Dict[str, Any]] = {f["id"]: f for f in HOUSEHOLD_FOODS}


def list_household_foods(veg_only: bool = False) -> List[Dict[str, Any]]:
    foods = [f for f in HOUSEHOLD_FOODS if (not veg_only or f["veg"])]
    return [
        {**f, "protein_per_100kcal": round((f["protein_g"] / f["kcal"]) * 100, 1) if f["kcal"] else 0.0}
        for f in foods
    ]


def summarize_home_meals(
    items: List[Dict[str, Any]],
    target_protein_g: float = 90.0,
    veg_only: bool = False,
) -> Dict[str, Any]:
    """Sum household portions and suggest top local staple swaps to close protein gap."""
    totals = {"kcal": 0.0, "protein_g": 0.0, "carbs_g": 0.0, "fat_g": 0.0}
    logged: List[Dict[str, Any]] = []

    for item in items:
        fid = str(item.get("food_id") or "").strip()
        servings = float(item.get("servings", 1.0))
        if servings < 0:
            raise ValueError("servings must be non-negative.")
        food = _FOOD_BY_ID.get(fid)
        if not food:
            raise ValueError(f"Unknown food_id '{fid}'.")
        totals["kcal"] += food["kcal"] * servings
        totals["protein_g"] += food["protein_g"] * servings
        totals["carbs_g"] += food["carbs_g"] * servings
        totals["fat_g"] += food["fat_g"] * servings
        logged.append({"food_id": fid, "name": food["name"], "servings": servings, "protein_g": round(food["protein_g"] * servings, 1)})

    totals = {k: round(v, 1) for k, v in totals.items()}
    protein_gap = round(max(0.0, target_protein_g - totals["protein_g"]), 1)

    suggestions: List[Dict[str, Any]] = []
    if protein_gap > 0:
        candidates = list_household_foods(veg_only=veg_only)
        # Rank by protein density per 100 kcal (no supplements needed)
        ranked = sorted(candidates, key=lambda x: x["protein_per_100kcal"], reverse=True)
        for cand in ranked[:3]:
            suggestions.append(
                {
                    "food_id": cand["id"],
                    "name": cand["name"],
                    "serving": cand["serving"],
                    "protein_g": cand["protein_g"],
                    "kcal": cand["kcal"],
                    "protein_per_100kcal": cand["protein_per_100kcal"],
                }
            )

    return {
        "totals": totals,
        "target_protein_g": target_protein_g,
        "protein_gap_g": protein_gap,
        "target_met": protein_gap == 0.0,
        "logged": logged,
        "suggestions": suggestions,
        "disclaimer": DISCLAIMER,
    }
