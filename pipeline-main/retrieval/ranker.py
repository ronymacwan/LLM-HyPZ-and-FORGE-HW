def ir_match_score(df, candidate):
    candidate = candidate.lower()
    mask = df["CWE"].str.lower().str.contains(candidate)
    return mask.sum()
