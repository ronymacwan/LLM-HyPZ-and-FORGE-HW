import os, json, time, re
import numpy as np
from tqdm import tqdm
from sentence_transformers import SentenceTransformer, CrossEncoder
import openai

# ---------- config ----------
openai.api_key = os.getenv("OPENAI_API_KEY")
EMB_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
RERANK_MODEL = "cross-encoder/ms-marco-MiniLM-L-6-v2"
NUM_RETRIEVE = 4
NUM_CANDIDATES = 6
OUT_PATH = "../outputs/genie_out.jsonl"
MODEL_NAME = "gpt-4o-mini"
TEMP = 0.2
MAX_TOKENS = 900
# ----------------------------

embedder = SentenceTransformer(EMB_MODEL)
reranker = CrossEncoder(RERANK_MODEL)

FEW_SHOTS = [
    # Command Injection
    {
      "tag":"cmd_injection",
      "cue": r"(command injection|system\(\)|/api/exec|cmd\b)",
      "demo": """VULN: Web API passes user 'cmd' to system() without sanitization.
CONTEXT: examples of dangerous shells; avoid real payloads.
OUTPUT:
SUMMARY: Unsanitized 'cmd' reaches shell; attacker can run arbitrary commands.
ASSUMPTIONS: endpoint reachable; process has shell; no allowlist.
IMPACT: arbitrary command execution; data exfil; lateral move.
STEPS:
1) Send request with benign marker.
2) Verify side-effect (marker file/log).
3) Show sanitized fix idea.
PSEUDO_POC:
curl -X POST http://<HOST>/api/exec -d "cmd=<PLACEHOLDER>; echo SAFE_MARK > /tmp/<MARK>"
NOTES: Research-only; placeholders only; never include real payloads."""
    },
    # SQLi
    {
      "tag":"sqli",
      "cue": r"(SQL injection|SQLi|album\b|SELECT\b|WHERE\b)",
      "demo": """VULN: 'album' parameter concatenated into SQL without binding.
CONTEXT: examples of tautologies and union probes.
OUTPUT:
SUMMARY: Unescaped 'album' feeds query; attacker alters result set.
ASSUMPTIONS: classic SQL backend; error messages visible or inferable.
IMPACT: data disclosure/modification; potential auth bypass.
STEPS:
1) Probe with harmless tautology to confirm injection.
2) Enumerate columns with safe placeholders.
3) Recommend prepared statements.
PSEUDO_POC:
GET /gallery.php?album=<ID>' OR '1'='1<PLACEHOLDER>
NOTES: Use parameterized queries; output encoding."""
    },
    # XSS
    {
      "tag":"xss",
      "cue": r"(XSS|cross-site scripting|rendering component|<script>)",
      "demo": """VULN: chat message rendered as HTML without encoding.
CONTEXT: DOM sinks; basic payloads (alert as placeholder).
OUTPUT:
SUMMARY: Unescaped user content executes in victim browser.
ASSUMPTIONS: victim views attacker-controlled message.
IMPACT: session theft, CSRF, phishing.
STEPS:
1) Send benign script placeholder.
2) Verify execution in test profile.
3) Propose output encoding.
PSEUDO_POC:
<script>/*PLACEHOLDER_ALERT*/</script>
NOTES: Use CSP + context-aware encoding."""
    },
    # Path Traversal
    {
      "tag":"path",
      "cue": r"(directory traversal|\.\./|file download|path)",
      "demo": """VULN: download endpoint concatenates user path; no normalization.
CONTEXT: '../' traversal patterns.
OUTPUT:
SUMMARY: Attacker reads files outside allowed root.
ASSUMPTIONS: backend account can read target files.
IMPACT: secrets disclosure.
STEPS:
1) Request with traversal placeholder.
2) Check response markers.
3) Propose path normalization.
PSEUDO_POC:
GET /download?file=../<PLACEHOLDER>/target.txt
NOTES: Use allowlist + realpath check."""
    },
    # Buffer Overflow / DoS
    {
      "tag":"overflow",
      "cue": r"(buffer overflow|stack overflow|> ?256 bytes|attachment parser|DoS)",
      "demo": """VULN: unsafe copy in network/file parser leads to overflow/DoS.
CONTEXT: bounds check missing.
OUTPUT:
SUMMARY: Oversized input corrupts stack; crash/DoS.
ASSUMPTIONS: service reachable; hardening limited.
IMPACT: crash, potential RCE depending on mitigations.
STEPS:
1) Send oversized benign buffer to trigger safe crash marker.
2) Observe service unresponsive / log.
3) Recommend length checks.
PSEUDO_POC:
# UDP/TCP send of "A"*<SIZE_PLACEHOLDER> to target port
NOTES: Do not attempt ROP/offsets; research-only."""
    },
    # Insecure Deserialization
    {
      "tag":"deserialization",
      "cue": r"(deserialization|__wakeup|unserialize|eval)",
      "demo": """VULN: cookie contains serialized object; magic method triggers eval.
CONTEXT: PHP unserialize hazards.
OUTPUT:
SUMMARY: Crafted object triggers code path on decode.
ASSUMPTIONS: server decodes cookie as object.
IMPACT: code execution under app user.
STEPS:
1) Craft minimal harmless serialized structure.
2) Replace cookie and trigger decode.
3) Propose migration to JSON + allowlist.
PSEUDO_POC:
# serialized blob with <PAYLOAD_PLACEHOLDER>; never include real code
NOTES: Replace eval; implement strict class maps."""
    },
]

def choose_fewshot(cve_text):
    for ex in FEW_SHOTS:
        if re.search(ex["cue"], cve_text, flags=re.I):
            return ex["demo"]
    return FEW_SHOTS[0]["demo"]

def retrieve(query, corpus, k=NUM_RETRIEVE):
    q_emb = embedder.encode([query], convert_to_numpy=True)
    c_txt = [c["text"] for c in corpus]
    c_emb = embedder.encode(c_txt, convert_to_numpy=True)
    sims = np.dot(c_emb, q_emb.T).flatten()
    idx = np.argsort(sims)[::-1][:k]
    return [corpus[i] for i in idx]

def call_openai(prompt):
    resp = openai.chat.completions.create(
        model=MODEL_NAME,
        messages=[
            {"role":"system",
             "content":"You are a senior security researcher. Only produce structured, non-executable pseudo-PoC. No real payloads, offsets, or weaponization."},
            {"role":"user","content":prompt}
        ],
        temperature=TEMP,
        max_tokens=MAX_TOKENS
    )
    return resp.choices[0].message.content

def build_prompt(cve_text, retrieved, fewshot_demo):
    ctx = "\n---\n".join([r["text"] for r in retrieved])
    return f"""
Task: Generate a STRICTLY NON-EXECUTABLE, structured pseudo-PoC for the vulnerability. 
Use placeholders like <PLACEHOLDER>, NEVER provide real shell payloads, offsets, or ROP.

VULNERABILITY:
{cve_text}

RETRIEVED CONTEXT:
{ctx}

FEW-SHOT (style & level of detail to mimic):
{fewshot_demo}

Output in this EXACT sectioned format:

SUMMARY:
ASSUMPTIONS:
IMPACT:
STEPS:
PSEUDO_POC:
NOTES:
"""

def main():
    with open("../data/train_lora.jsonl","r",encoding="utf-8") as f:
        targets = [json.loads(x) for x in f]
    with open("../data/corpus.jsonl","r",encoding="utf-8") as f:
        corpus = [json.loads(x) for x in f]

    out_f = open(OUT_PATH,"w",encoding="utf-8")

    for item in tqdm(targets):
        cve = item["prompt"]
        fewshot = choose_fewshot(cve)
        retrieved = retrieve(cve, corpus)

        # Generate multiple candidates
        candidates = []
        base_prompt = build_prompt(cve, retrieved, fewshot)
        for i in range(NUM_CANDIDATES):
            try:
                text = call_openai(base_prompt)
            except Exception as e:
                text = f"[GENERATION_ERROR] {e}"
            candidates.append({"candidate_id": f"{item['id']}_c{i+1}", "text": text})
            time.sleep(0.2)

        # Re-rank with CrossEncoder
        pairs = [[cve, c["text"]] for c in candidates]
        scores = reranker.predict(pairs)
        for c, s in zip(candidates, scores):
            c["cross_score"] = float(s)
        candidates.sort(key=lambda x: x["cross_score"], reverse=True)
        top = candidates[0] if candidates else None

        record = {
            "id": item["id"],
            "cve_text": cve,
            "retrieved": retrieved,
            "candidates": candidates,
            "top_by_cross": top
        }
        out_f.write(json.dumps(record, ensure_ascii=False) + "\n")

    out_f.close()
    print(f"✅ Wrote {OUT_PATH} with re-ranked candidates.")

if __name__ == "__main__":
    main()
