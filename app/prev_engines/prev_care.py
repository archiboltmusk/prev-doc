from __future__ import annotations
from typing import Dict, List


def evaluate_screenings(age: int, last_logged_days: Dict[str, int], has_diabetes_risk: bool = False) -> List[Dict]:
    rules = [
        ("Blood Pressure", 365, age >= 18),
        ("HbA1c", 180 if has_diabetes_risk else 1095, age >= 25 or has_diabetes_risk),
        ("Lipid Panel", 1825 if age < 40 else 365, age >= 20),
        ("Vitamin D", 365, age >= 18),
        ("Adult Influenza Vaccine", 365, age >= 18),
    ]
    out = []
    for title, interval, applies in rules:
        if not applies:
            continue
        age_days = last_logged_days.get(title)
        if age_days is None:
            status = "Overdue"
            note = "No reading on record"
        elif age_days > interval:
            status = "Overdue"
            note = f"{age_days - interval}d past cadence"
        elif age_days >= int(interval * 0.85):
            status = "Due Soon"
            note = f"Due in {interval - age_days}d"
        else:
            status = "Up to Date"
            note = f"Next check in {interval - age_days}d"
        out.append({"title": title, "status": status, "note": note})
    return out


def local_advisory(temp_c: float, humidity_pct: float, aqi: int, monsoon_season: bool = False, city: str = "Purulia") -> Dict:
    alerts: List[str] = []
    outdoor_load = "Normal"
    if temp_c >= 38.0 or (temp_c >= 34.0 and humidity_pct >= 65.0):
        outdoor_load = "Ease Back"
        alerts.append("Heat stress risk — shift outdoor runs/walks to before 07:30 and hydrate with electrolytes.")
    if aqi >= 200:
        outdoor_load = "Indoor"
        alerts.append(f"Poor air quality (AQI {aqi}) — prefer indoor Zone-2 or strength work.")
    elif aqi >= 101:
        alerts.append(f"Moderate AQI ({aqi}) — shorten intense outdoor intervals.")
    if monsoon_season:
        alerts.append("Monsoon advisory — clear standing water and use evening vector protection.")
    return {"city": city, "outdoor_load": outdoor_load, "advisories": alerts}
