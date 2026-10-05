import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import pandas as pd
from backend.app.core.config import settings

datasets_dir = settings.PROJECT_ROOT / "datasets"

for filename in sorted(os.listdir(datasets_dir)):
    if filename.endswith(".csv"):
        filepath = os.path.join(datasets_dir, filename)
        try:
            df = pd.read_csv(filepath, nrows=100)
            print(f"=== {filename} ===")
            print(f"Columns: {list(df.columns)}")
            if 'label' in df.columns or 'Label' in df.columns:
                col = 'label' if 'label' in df.columns else 'Label'
                print(f"Label col '{col}' unique values: {df[col].unique()}")
            print("-" * 50)
        except Exception as e:
            print(f"Error reading {filename}: {e}")
