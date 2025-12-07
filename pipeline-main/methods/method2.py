# methods/method2.py

"""
Method 2: Data-driven sanity check + CWE ranking.

Inputs:
  - df: pandas DataFrame loaded from standardized_cve_cwe_dataset.xlsx
        columns: ["CVE", "CWE", "Description", "PoC"]
  - poc: target PoC string (from JSON)
  - m1_result: output of method1_predict(..), dict with:
        {
          "final_topN": [ {"cwe": "...", "source": "..."}, ... ],
          "raw_llm_output_expand": "...",
          "raw_llm_output_select": "...",
          ...
        }

Behavior:
  1. Take CWE candidates from Method 1 (final_topN).
  2. Filter them to only those that actually appear in df["CWE"].
  3. For each candidate, compute frequency in df (how many rows use this CWE).
  4. Sort candidates by frequency (high → low).
  5. Ask LLM once to pick the best CWE given:
       - target PoC
       - candidate list with frequencies
  6. Return:
       {
         "ranked": [ {"cwe": ..., "freq": ...}, ... ],
         "llm_best": {"cwe": ..., "reason": ...} or None on failure,
         "fallback_best": {"cwe": ..., "freq": ...},
         "raw_llm_output": "<raw LLM string>"
       }
"""

from typing import Dict, Any, List
import json

from utils.llm import call_llm


def _json_load_safe(text: str):
    """
    JSON parser that supports:
      - pure JSON
      - ```json ... ``` fenced blocks
      - list / object JSON
    """
    if not text:
        return None

    cleaned = text.strip()

    # Remove fenced code block wrapper if present
    if cleaned.startswith("```"):
        # strip outer ```...``` first
        cleaned = cleaned.strip("`").strip()
        # remove leading 'json' if present
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:].strip()

    # Try direct list
    if cleaned.startswith("["):
        try:
            return json.loads(cleaned)
        except Exception:
            pass

    # Try direct object
    if cleaned.startswith("{"):
        try:
            return json.loads(cleaned)
        except Exception:
            pass

    # Fallback: extract first [...] or {...}
    try:
        s = cleaned.index("[")
        e = cleaned.rindex("]") + 1
        return json.loads(cleaned[s:e])
    except Exception:
        try:
            s = cleaned.index("{")
            e = cleaned.rindex("}") + 1
            return json.loads(cleaned[s:e])
        except Exception:
            return None


def _extract_candidates_from_m1(m1_result: Dict[str, Any]) -> List[str]:
    """
    Extract CWE candidate list from Method 1 output.
    We prefer m1_result["final_topN"] if available.
    """
    cwes: List[str] = []

    # Prefer structured final_topN
    final_topN = m1_result.get("final_topN") or []
    if isinstance(final_topN, list) and final_topN:
        for item in final_topN:
            cwe = str(item.get("cwe", "")).strip()
            if cwe:
                cwes.append(cwe)

    # If final_topN is empty, fallback to raw_llm_output_select
    if not cwes:
        raw_select = m1_result.get("raw_llm_output_select", "")
        parsed = _json_load_safe(raw_select)
        if isinstance(parsed, list):
            for item in parsed:
                cwe = str(item.get("cwe", "")).strip()
                if cwe:
                    cwes.append(cwe)

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for c in cwes:
        if c not in seen:
            seen.add(c)
            unique.append(c)
    return unique


def method2_predict(
    df,
    poc: str,
    m1_result: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Method 2: given the dataset, target PoC, and Method 1 result,
    produce a ranked CWE list and a best CWE suggestion.
    """

    # 1) Extract CWE candidates from Method 1
    candidates = _extract_candidates_from_m1(m1_result)

    if not candidates:
        return {
            "ranked": [],
            "llm_best": None,
            "fallback_best": None,
            "raw_llm_output": "",
            "note": "No candidates extracted from Method 1."
        }

    # 2) Filter to CWEs that exist in df["CWE"]
    #    We allow minor formatting issues by simple string equality.
    df_cwes = df["CWE"].astype(str)
    filtered = []
    for cwe in candidates:
        freq = int((df_cwes == cwe).sum())
        if freq > 0:
            filtered.append({"cwe": cwe, "freq": freq})

    # If nothing survives filtering, fall back to original candidates (with freq=0)
    if not filtered:
        filtered = [{"cwe": c, "freq": 0} for c in candidates]

    # 3) Sort by frequency (high → low)
    filtered.sort(key=lambda x: x["freq"], reverse=True)

    # Fallback best according to data frequency
    fallback_best = filtered[0]

    # 4) Ask LLM to pick best CWE based on PoC + frequencies
    candidate_block = "\n".join(
        f"- {item['cwe']} (frequency in dataset: {item['freq']})"
        for item in filtered
    )

    prompt = f"""
You are a vulnerability classification assistant.

We have the following CWE candidates, with their frequencies in our dataset:

{candidate_block}

Target PoC:
{poc}

TASK:
1. Based on the PoC semantics AND the frequency prior, choose the single BEST CWE.
2. Return ONLY a JSON object in this format:
{{
  "cwe": "<CWE-ID>",
  "reason": "<short explanation>"
}}
"""
    raw_llm = call_llm(prompt)
    parsed_best = _json_load_safe(raw_llm)

    llm_best = None
    if isinstance(parsed_best, dict) and "cwe" in parsed_best:
        # Normalize to simple dict
        llm_best = {
            "cwe": str(parsed_best.get("cwe", "")).strip(),
            "reason": str(parsed_best.get("reason", "")).strip(),
        }

    return {
        "ranked": filtered,
        "llm_best": llm_best,
        "fallback_best": fallback_best,
        "raw_llm_output": raw_llm,
    }
