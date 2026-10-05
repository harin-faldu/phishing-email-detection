import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import pandas as pd
import json
from backend.app.core.config import settings

datasets_dir = settings.PROJECT_ROOT / "datasets"
summary = {}

for filename in os.listdir(datasets_dir):
    if filename.endswith(".csv"):
        filepath = os.path.join(datasets_dir, filename)
        file_size_mb = os.path.getsize(filepath) / (1024 * 1024)
        try:
            # Read first 5 rows to inspect structure quickly
            df_sample = pd.read_csv(filepath, nrows=5)
            # Count rows quickly
            with open(filepath, 'rb') as f:
                num_lines = sum(1 for _ in f) - 1
            
            summary[filename] = {
                "size_mb": round(file_size_mb, 2),
                "approx_rows": num_lines,
                "columns": list(df_sample.columns),
                "sample_row": df_sample.iloc[0].to_dict() if len(df_sample) > 0 else {}
            }
        except Exception as e:
            summary[filename] = {
                "size_mb": round(file_size_mb, 2),
                "error": str(e)
            }

print(json.dumps(summary, indent=2, default=str))
