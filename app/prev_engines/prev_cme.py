from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class CMECredit:
    title: str
    hours: float
    category: str


@dataclass
class ReviewCardState:
    interval_days: int = 1
    ease: float = 2.5
    repetitions: int = 0


def summarize_cme(credits: List[CMECredit], required_hours: float = 30.0) -> Dict:
    earned = round(sum(max(0.0, c.hours) for c in credits), 1)
    deficit = round(max(0.0, required_hours - earned), 1)
    pct = round(min(100.0, (earned / required_hours) * 100.0), 1) if required_hours > 0 else 100.0
    return {"earned_hours": earned, "required_hours": required_hours, "deficit_hours": deficit, "percent_complete": pct}


def sm2_next(state: ReviewCardState, quality: int) -> ReviewCardState:
    q = max(0, min(5, quality))
    if q < 3:
        return ReviewCardState(interval_days=1, ease=max(1.3, state.ease - 0.2), repetitions=0)
    reps = state.repetitions + 1
    if reps == 1:
        interval = 1
    elif reps == 2:
        interval = 6
    else:
        interval = max(1, round(state.interval_days * state.ease))
    new_ease = max(1.3, round(state.ease + (0.1 - (5 - q) * (0.08 + (5 - q) * 0.02)), 2))
    return ReviewCardState(interval_days=interval, ease=new_ease, repetitions=reps)


STARTER_DECK = [
    {"topic": "Hypertension", "prompt": "Emergency BP threshold requiring immediate evaluation?", "answer": ">=180/120 mmHg with or without target-organ symptoms."},
    {"topic": "Metabolic", "prompt": "Optimal South-Asian TG/HDL ratio target?", "answer": "<2.0 (borderline 2.0–3.0, elevated >3.0)."},
    {"topic": "Renal", "prompt": "eGFR threshold below which metformin is avoided?", "answer": "<30 mL/min/1.73m2."},
]
