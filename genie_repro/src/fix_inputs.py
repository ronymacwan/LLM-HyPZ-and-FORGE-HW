import os, json

INPUT_DIR = "data/inputs"

for fname in os.listdir(INPUT_DIR):
    if not fname.endswith(".json"):
        continue

    path = os.path.join(INPUT_DIR, fname)
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    # 如果已经有 id，跳过
    if "id" in data and data["id"]:
        print(f"[OK] {fname} already has id = {data['id']}")
        continue

    # 如果没有 id，则从 cve_id 或文件名推断
    if "cve_id" in data:
        new_id = data["cve_id"]
    else:
        new_id = os.path.splitext(fname)[0]

    data["id"] = new_id

    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    print(f"[FIXED] {fname} → id = {new_id}")
