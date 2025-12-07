# methods/method3.py

from typing import Dict, Any
import json
from utils.llm import call_llm


def _json_load_safe(text: str):
    """
    JSON parser that supports:
      - pure JSON
      - fenced code blocks ```json
      - list or object
    """
    if not text:
        return None

    cleaned = text.strip()

    # remove fenced block
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`").strip()
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:].strip()

    # try direct JSON
    if cleaned.startswith("{") or cleaned.startswith("["):
        try:
            return json.loads(cleaned)
        except:
            pass

    # try extracting the first {...}
    try:
        s = cleaned.index("{")
        e = cleaned.rindex("}") + 1
        return json.loads(cleaned[s:e])
    except:
        return None


def method3_predict(poc: str, m2: Dict[str, Any]) -> Dict[str, Any]:
    """
    Final decision layer:
    - Take Method2's ranked candidates
    - Perform multi-round semantic reasoning
    - Output final CWE + explanation
    """

    ranked = m2.get("ranked", [])
    if not ranked:
        return {
            "prediction": None,
            "reason": "Method 2 returned no ranked candidates.",
            "supporting_candidates": [],
            "raw_llm_output": ""
        }

    # Build candidate list
    candidate_list = "\n".join(
        f"- {item['cwe']} (freq={item['freq']})"
        for item in ranked
    )

    prompt = f"""
You are the FINAL decision module in a 3-stage vulnerability classification pipeline.

Previous stages have already produced a ranked list of possible CWE categories.
Your task is NOT to generate new candidates. Your task is:
  (1) Inspect the provided PoC
  (2) Inspect the candidate CWE list (already validated)
  (3) Perform semantic reasoning and choose ONE final CWE
  (4) Explain why this CWE best matches the PoC
  (5) Optionally assign a score (0–1) to each candidate, representing confidence

Return ONLY JSON in the following format:

{{
  "prediction": "CWE-XXX",
  "reason": "detailed explanation of why this CWE fits the PoC",
  "supporting_candidates": [
    {{ "cwe": "CWE-XXX", "score": 0.95 }},
    {{ "cwe": "CWE-YYY", "score": 0.72 }}
  ]
}}

==== PoC ====
{poc}

==== Ranked CWE candidates (from Method 2) ====
{candidate_list}
"""

    raw = call_llm(prompt)
    parsed = _json_load_safe(raw)

    if isinstance(parsed, dict) and "prediction" in parsed:
        return {
            "prediction": parsed.get("prediction"),
            "reason": parsed.get("reason"),
            "supporting_candidates": parsed.get("supporting_candidates", []),
            "raw_llm_output": raw
        }

    # fallback
    return {
        "prediction": m2["fallback_best"]["cwe"],
        "reason": "LLM JSON parse failed; using fallback best candidate.",
        "supporting_candidates": [],
        "raw_llm_output": raw
    }
