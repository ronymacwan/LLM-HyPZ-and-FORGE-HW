# retrieval/keyword_search.py

import pandas as pd

def keyword_score(query: str, text: str) -> int:
    """Simple keyword overlap scorer with NaN-safe handling."""
    if not isinstance(text, str):
        text = ""
    if not isinstance(query, str):
        query = ""
    query_words = query.lower().split()
    text = text.lower()
    return sum(1 for w in query_words if w in text)


def retrieve_top_k(df: pd.DataFrame, query: str, k: int = 10):
    """
    Retrieve top-k rows by keyword score using Description column.
    This function is NaN-safe and robust to missing Description values.
    """
    if "Description" not in df.columns:
        raise KeyError("Column 'Description' not found in dataset")

    # Fill NaN as empty string, avoids float .lower() crash
    desc_series = df["Description"].fillna("").astype(str)

    scores = desc_series.apply(lambda t: keyword_score(query, t))
    df = df.copy()
    df["score"] = scores

    # Return rows with highest scores
    return df.sort_values("score", ascending=False).head(k)
