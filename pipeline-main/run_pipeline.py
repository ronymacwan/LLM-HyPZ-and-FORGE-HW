# run_pipeline.py

import os
import json

from utils.excel_loader import load_dataset
from utils.json_loader import load_poc_from_json

# three-stage pipeline
from methods.method1_db_augmented import method1_predict
from methods.method2 import method2_predict
from methods.method3 import method3_predict


def save_output(obj, filename):
    """
    Save output JSON into ./output directory.
    """
    os.makedirs("output", exist_ok=True)
    path = os.path.join("output", filename)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
    print(f"[Saved] {path}")


def main():

    print("=== Loading dataset ===")
    df = load_dataset()

    print("=== Loading PoC ===")
    poc = load_poc_from_json("test/sample_poc.json")   # <==== 你的测试文件

    print("\n=== Input PoC ===")
    print(poc)

    # ---------------------------
    # Method 1
    # ---------------------------
    print("\n=== Running Method 1 (LLM expansion + IR) ===")
    m1 = method1_predict(df, poc, k_ir=10, k_final=10)

    print("\n=== Method 1 Result ===")
    print(m1)
    save_output(m1, "method1.json")

    # ---------------------------
    # Method 2
    # ---------------------------
    print("\n=== Running Method 2 (Sanity Check + Ranking) ===")
    m2 = method2_predict(df, poc, m1)

    print("\n=== Method 2 Result ===")
    print(m2)
    save_output(m2, "method2.json")

    # ---------------------------
    # Method 3
    # ---------------------------
    print("\n=== Running Method 3 (Final Decision) ===")
    m3 = method3_predict(poc, m2)

    print("\n=== Method 3 Result ===")
    print(m3)
    save_output(m3, "method3.json")

    # ---------------------------
    # Final combined
    # ---------------------------
    final = {
        "method1": m1,
        "method2": m2,
        "method3": m3
    }

    print("\n=== Final Combined Output ===")
    print(final)
    save_output(final, "final.json")


if __name__ == "__main__":
    main()
