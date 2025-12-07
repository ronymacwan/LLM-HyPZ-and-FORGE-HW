# methods/method1_db_augmented.py

"""
Method 1: IR-augmented + LLM-expanded CWE candidate generation.

Key behavior (based on your final clarified design):
  1. Use IR to retrieve top_k_ir vulnerabilities from a large dataset.
     These form a coarse candidate context (high recall, low precision).
  
  2. Provide these IR candidates + the target PoC to the LLM.
     The LLM is explicitly allowed to:
        - select candidates from IR results, AND
        - propose additional CWE candidates beyond the IR scope.
  
  3. LLM returns an enlarged candidate pool (typically 15–30 items).

  4. LLM is then asked to select exactly k_final final CWE candidates
     from (IR_candidates ∪ LLM_generated_candidates),
     yielding the "Method 1 final top-N".

The output is a structured dictionary:
{
  "final_topN": [
      {"cwe": "CWE-120", "source": "from_ir"},
      {"cwe": "CWE-415", "source": "beyond_ir"},
      ...
  ],
  "raw_llm_output_expand": "<raw JSON from LLM expansion>",
  "raw_llm_output_select": "<raw JSON from LLM final selection>",
  "ir_candidates": [
      {"cwe": "...", "description": "...", "poc": "..."},
      ...
  ]
}
"""

from typing import List, Dict, Any
import json

from utils.llm import call_llm
from retrieval.keyword_search import retrieve_top_k


def _format_ir_context(ir_df) -> str:
    """
    Format IR-retrieved samples into a concise context block for the LLM.
    PoC is truncated for prompt size control.
    """
    lines = []
    for idx, (_, row) in enumerate(ir_df.iterrows(), start=1):
        cwe = str(row.get("CWE", "")).strip()
        desc = str(row.get("Description", "")).strip()
        poc = str(row.get("PoC", "")).strip()

        if len(poc) > 300:
            poc_snip = poc[:300] + " ..."
        else:
            poc_snip = poc

        block = (
            f"[{idx}]\n"
            f"  CWE: {cwe}\n"
            f"  Description: {desc}\n"
            f"  PoC:\n{poc_snip}\n"
        )
        lines.append(block)

    return "\n".join(lines)


def _json_load_safe(text: str):
    """
    JSON parser that supports:
      - pure JSON
      - ```json ... ``` fenced blocks
      - list-only JSON like [...]
    """
    if not text:
        return None

    cleaned = text.strip()

    # Remove fenced code block wrapper
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`").strip()
        # remove possible "json" header
        if cleaned.startswith("json"):
            cleaned = cleaned[4:].strip()

    # Direct list JSON
    if cleaned.startswith("["):
        try:
            return json.loads(cleaned)
        except:
            pass

    # Direct object JSON
    if cleaned.startswith("{"):
        try:
            return json.loads(cleaned)
        except:
            pass

    # Fallback: extract first [...] inside text
    try:
        s = cleaned.index("[")
        e = cleaned.rindex("]") + 1
        return json.loads(cleaned[s:e])
    except:
        return None


def method1_predict(
    df,
    poc: str,
    k_ir: int = 10,
    k_final: int = 10,
) -> Dict[str, Any]:
    """
    Execute Method 1 end-to-end:
      1. IR retrieve top_k_ir vulnerabilities.
      2. LLM expands candidate space beyond IR.
      3. LLM selects final top-k_final CWE candidates.
    """

    # ---------------------------------------------------------
    # Step 1: IR retrieval (high recall)
    # ---------------------------------------------------------
    ir_df = retrieve_top_k(df, poc, k=k_ir)

    ir_candidates = []
    for _, row in ir_df.iterrows():
        ir_candidates.append({
            "cwe": str(row.get("CWE", "")).strip(),
            "description": str(row.get("Description", "")).strip(),
            "poc": str(row.get("PoC", "")).strip()
        })

    ir_context = _format_ir_context(ir_df)

    # ---------------------------------------------------------
    # Step 2: LLM expansion (LLM can propose beyond-IR CWE)
    # ---------------------------------------------------------
    expand_prompt = f"""
You are a vulnerability analyst.

We retrieved the following {k_ir} candidate vulnerabilities from a large database:

{ir_context}

Now analyze the target PoC:
{poc}

TASK:
1. Propose an expanded list of possible CWE candidates.
2. This list MUST include all relevant IR candidates you consider useful,
   AND it may also include additional CWE types NOT found in the IR list.
3. Return only a JSON list of objects:
[
  {{ "cwe": "CWE-120", "source": "from_ir" }},
  {{ "cwe": "CWE-415", "source": "beyond_ir" }},
  ...
]
"""
    raw_expand = call_llm(expand_prompt)
    expanded_list = _json_load_safe(raw_expand)
    if not isinstance(expanded_list, list):
        expanded_list = []

    # ---------------------------------------------------------
    # Step 3: LLM final selection (select exactly k_final)
    # ---------------------------------------------------------
    selection_prompt = f"""
You previously produced an expanded list of CWE candidates.

Expanded candidate list (JSON):
{json.dumps(expanded_list, indent=2)}

Now select EXACTLY {k_final} final CWE candidates that best match the target PoC:
{poc}

Return ONLY a JSON list of objects:
[
  {{ "cwe": "...", "source": "..." }},
  ...
]
(Length must be exactly {k_final} items.)
"""
    raw_select = call_llm(selection_prompt)
    final_topN = _json_load_safe(raw_select)
    if not isinstance(final_topN, list):
        final_topN = []

    # ---------------------------------------------------------
    # Build final output
    # ---------------------------------------------------------
    return {
        "final_topN": final_topN,
        "raw_llm_output_expand": raw_expand,
        "raw_llm_output_select": raw_select,
        "ir_candidates": ir_candidates,
    }
