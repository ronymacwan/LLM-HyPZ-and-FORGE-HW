import json
from pathlib import Path

def load_poc_from_json(path):
    path = Path(path)

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    for key in ["poc", "PoC", "code", "exploit", "payload", "text"]:
        if key in data:
            return data[key]

    raise ValueError(f"No PoC-like field found in {path}")
