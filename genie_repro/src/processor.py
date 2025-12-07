#!/usr/bin/env python3
"""
processor.py  (fixed)

Processor + Knowledge Builder with LLM integration (default model: gpt-4o-mini).
This version escapes braces in the KB prompt template so .format() won't fail.
"""

from typing import Dict, Any, List, Optional, Tuple
import os
import json
import argparse
import datetime
import re
import sys

# ----------------------------- LLM adapter ----------------------------------
def call_llm_completion(prompt: str, model: str = "gpt-4o-mini",
                        max_tokens: int = 1024, temperature: float = 0.0) -> str:
    """
    Compatible with both openai<1.0 (legacy) and openai>=1.0 (current).
    Returns the model's text content.
    """
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY not set.")

    # Try new SDK (>=1.0)
    try:
        from openai import OpenAI
        client = OpenAI(api_key=api_key)
        resp = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": "You are a Knowledge Builder. Output VALID JSON only per instructions."},
                {"role": "user", "content": prompt},
            ],
            temperature=temperature,
            max_tokens=max_tokens,
        )
        return resp.choices[0].message.content
    except Exception as new_err:
        # Fallback to legacy SDK (<1.0)
        try:
            import openai
            openai.api_key = api_key
            resp = openai.ChatCompletion.create(
                model=model,
                messages=[
                    {"role": "system", "content": "You are a Knowledge Builder. Output VALID JSON only per instructions."},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                max_tokens=max_tokens,
            )
            return resp["choices"][0]["message"]["content"]
        except Exception as old_err:
            raise RuntimeError(f"LLM call failed. New-style error: {new_err} | Legacy-style error: {old_err}")

# ----------------------------- Prompt templates -----------------------------
# NOTE: all literal braces in the JSON schema are doubled {{ and }} so .format() is safe.
KB_PROMPT_TEMPLATE = """
You are a Knowledge Builder. Input: a CVE id, a short description, CWE(s), and any available references or patch commit URLs.
Task: produce ONLY a JSON object (no surrounding text) that conforms to the following schema (include keys even if null):

{{
  "id": "<CVE id string>",
  "description": "<short 1-2 sentence description>",
  "cwe": ["CWE-..."],
  "affected_versions": "<string or null>",
  "references": ["..."],
  "patch_commits": ["..."],
  "repo_urls": ["..."],
  "poc_snippet": {{ "language": "<lang>", "script": "<code or http raw>", "notes": "<notes>" }},
  "poc_type": "executable|http|natural|missing",
  "root_cause": [ {{ "file":"path or null", "function":"name or null", "explanation":"short explanation" }} ],
  "setup_hints": ["step commands (short)"],
  "estimated_requirements": ["network/webserver", "native-build-tools", "..."],
  "confidence": 0.0,
  "generation_metadata": {{"kb_generator":"knowledge-builder-llm","llm_model":"{model}","generated_at":"<iso timestamp>"}}
}}

You will be provided input sections. Use them and infer missing fields conservatively.
- If patch_commits are present, prefer to use them to identify root_cause (file/function).
- For poc_snippet: if you can produce a small non-destructive runnable snippet, do so and mark poc_type as 'executable'; if only a description, set poc_type to 'natural' and give a short scaffold or prompt.
- Keep explanations short (<= 40 words). Do NOT invent network hosts, credentials, or destructive steps.
- Return valid JSON only.
----
INPUT:
{input_text}
"""

# ----------------------------- Critic functions ------------------------------
def python_syntax_check(code: str) -> Tuple[bool, Optional[str]]:
    try:
        compile(code, "<poc>", "exec")
        return True, None
    except Exception as e:
        return False, str(e)

def simple_confidence_from_checks(kb: Dict[str, Any], critic_results: Dict[str, Any]) -> float:
    score = 0.0
    if critic_results.get("python_syntax_ok"):
        score += 0.3
    if kb.get("poc_type") and kb.get("poc_type") != "missing":
        score += 0.2
    rc = kb.get("root_cause") or []
    if any(item.get("file") for item in rc):
        score += 0.2
    if kb.get("setup_hints"):
        score += 0.2
    return min(score, 0.99)

# ----------------------------- KB building ----------------------------------
def build_kb_with_llm(cve: Dict[str, Any], model: str = "gpt-4o-mini", use_mock: bool = False) -> Dict[str, Any]:
    kb_template: Dict[str, Any] = {
        "id": cve.get("id"),
        "description": cve.get("description"),
        "cwe": cve.get("cwe") if isinstance(cve.get("cwe"), list) else ([cve.get("cwe")] if cve.get("cwe") else []),
        "affected_versions": cve.get("affected_versions") or None,
        "references": cve.get("references") or [],
        "patch_commits": cve.get("patch_commits") or [],
        "repo_urls": cve.get("repo_urls") or [],
        "poc_snippet": None,
        "poc_type": "missing",
        "root_cause": [],
        "setup_hints": [],
        "estimated_requirements": [],
        "confidence": 0.0,
        "generation_metadata": {
            "kb_generator": "knowledge-builder-llm",
            "llm_model": model,
            "generated_at": datetime.datetime.utcnow().isoformat() + "Z"
        }
    }

    # Mock behavior (no LLM) for testing
    if use_mock:
        desc = (kb_template["description"] or "").lower()
        if "sql" in desc or "injection" in desc:
            kb_template["poc_type"] = "http"
            kb_template["poc_snippet"] = {
                "language": "http",
                "script": "GET /search?q=' OR '1'='1 HTTP/1.1\\nHost: vulnerable.example.com\\n",
                "notes": "mock PoC"
            }
            kb_template["root_cause"] = [{
                "file": "routes/search.py",
                "function": "login_handler",
                "explanation": "unsanitized concatenation of username into SQL"
            }]
            kb_template["setup_hints"] = ["Start web server; install ExampleCMS==<vulnerable-version>"]
            kb_template["estimated_requirements"] = ["network/webserver", "http-client or curl"]
        else:
            kb_template["poc_type"] = "natural"
            kb_template["poc_snippet"] = {
                "language": "text",
                "script": "Advisory description only; request LLM to produce PoC scaffold",
                "notes": "mock prompt"
            }
            kb_template["setup_hints"] = ["Clone repo; inspect function X"]
        critic_results: Dict[str, Any] = {}
        if kb_template["poc_snippet"] and kb_template["poc_snippet"].get("language") == "python":
            ok, err = python_syntax_check(kb_template["poc_snippet"]["script"])
            critic_results["python_syntax_ok"] = ok
            critic_results["python_syntax_err"] = err
        kb_template["confidence"] = simple_confidence_from_checks(kb_template, critic_results)
        kb_template["generation_metadata"]["mock"] = True
        kb_template["generation_metadata"]["critic_results"] = critic_results
        return kb_template

    # Build LLM prompt and call the LLM
    input_text = "CVE: {id}\\nDescription: {desc}\\nCWE: {cwe}\\nReferences: {refs}\\nPatch commits: {patches}\\nRepo URLs: {repos}\\n".format(
        id=cve.get("id"),
        desc=cve.get("description") or "",
        cwe=", ".join(kb_template["cwe"] or []),
        refs="; ".join(kb_template["references"] or []),
        patches="; ".join(kb_template["patch_commits"] or []),
        repos="; ".join(kb_template["repo_urls"] or [])
    )
    prompt = KB_PROMPT_TEMPLATE.format(model=model, input_text=input_text)

    raw = call_llm_completion(prompt, model=model, max_tokens=1024, temperature=0.0)

    # Parse JSON output robustly
    try:
        parsed = json.loads(raw)
    except Exception:
        m = re.search(r'(\{.*\})', raw, re.S)
        if m:
            try:
                parsed = json.loads(m.group(1))
            except Exception as e2:
                raise RuntimeError(f"Failed to parse JSON from LLM output. Raw output:\n{raw}\nParse error: {e2}") from e2
        else:
            raise RuntimeError(f"LLM did not return JSON. Raw output:\n{raw}")

    # Merge results into template
    for k in list(kb_template.keys()):
        if k in parsed:
            kb_template[k] = parsed[k]

    # Critic: python syntax check if needed
    critic_results: Dict[str, Any] = {}
    if kb_template.get("poc_type") == "executable" and kb_template.get("poc_snippet", {}).get("language") == "python":
        code = kb_template["poc_snippet"].get("script", "")
        ok, err = python_syntax_check(code)
        critic_results["python_syntax_ok"] = ok
        critic_results["python_syntax_err"] = err

    kb_template["confidence"] = simple_confidence_from_checks(kb_template, critic_results)
    kb_template["generation_metadata"]["critic_results"] = critic_results
    return kb_template

# ----------------------------- I/O helpers ---------------------------------
def write_kb(outdir: str, kb: Dict[str, Any]) -> str:
    cve_id = kb.get("id") or "unknown"
    d = os.path.join(outdir, cve_id)
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "kb.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(kb, f, indent=2)
    return path

def load_json_file(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def process_inputs(input_path: str, outdir: str, model: str, use_mock: bool) -> List[str]:
    created: List[str] = []
    if os.path.isdir(input_path):
        files = sorted([os.path.join(input_path, f) for f in os.listdir(input_path) if f.lower().endswith(".json")])
    else:
        files = [input_path]
    for fp in files:
        try:
            cve = load_json_file(fp)
        except Exception as e:
            print(f"[!] Failed to load {fp}: {e}", file=sys.stderr)
            continue
        print(f"[+] Processing {fp} ...")
        kb = build_kb_with_llm(cve, model=model, use_mock=use_mock)
        kb["generation_metadata"]["generated_at"] = datetime.datetime.utcnow().isoformat() + "Z"
        outpath = write_kb(outdir, kb)
        created.append(outpath)
        print(f"[+] Wrote KB -> {outpath} (confidence={kb.get('confidence')})")
    return created

# ----------------------------- CLI -----------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Processor + Knowledge Builder with LLM integration (default model: gpt-4o-mini)")
    parser.add_argument("--input", "-i", default="data/inputs", help="Input file or folder (default: data/inputs)")
    parser.add_argument("--outdir", "-o", default="data/kb", help="Output KB root (default: data/kb)")
    parser.add_argument("--model", "-m", default="gpt-4o-mini", help="LLM model to use (default: gpt-4o-mini)")
    parser.add_argument("--mock", action="store_true", help="Run in mock mode (no LLM calls, deterministic synthetic KBs)")
    args = parser.parse_args()

    created = process_inputs(args.input, args.outdir, args.model, args.mock)
    print(f"[+] Done. {len(created)} KB files created.")

if __name__ == "__main__":
    main()
