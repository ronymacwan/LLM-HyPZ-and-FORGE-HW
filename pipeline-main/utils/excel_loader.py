import pandas as pd
from pathlib import Path

import pandas as pd

def load_dataset(path="data/standardized_cve_cwe_dataset.xlsx"):
    return pd.read_excel(path)
