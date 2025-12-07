# utils/llm.py  (final, works with openai>=1.0)

import os
from openai import OpenAI

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
if not OPENAI_API_KEY:
    raise ValueError("No OPENAI_API_KEY found. Set it via environment variable.")

client = OpenAI(api_key=OPENAI_API_KEY)

def call_llm(prompt: str, model: str = "gpt-4o-mini", max_retries: int = 2) -> str:
    """
    Unified LLM call function for the pipeline.
    Returns ONLY the message content (string), never raw object.
    Compatible with new OpenAI SDK (>=1.0).
    """

    for attempt in range(max_retries):
        try:
            completion = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0
            )

            # New SDK: response.choices[0].message.content
            return completion.choices[0].message.content

        except Exception as e:
            print(f"[LLM ERROR] attempt {attempt+1}: {e}")

    return ""
