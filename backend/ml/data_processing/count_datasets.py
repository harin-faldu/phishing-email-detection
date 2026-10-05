import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import pandas as pd
from backend.app.core.config import settings

datasets_dir = settings.PROJECT_ROOT / "datasets"

email_files = [
    "CEAS_08.csv",
    "Enron.csv",
    "Ling.csv",
    "Nazario.csv",
    "Nigerian_Fraud.csv",
    "SpamAssasin.csv",
    "phishing_email.csv"
]

for filename in email_files:
    filepath = os.path.join(datasets_dir, filename)
    if os.path.exists(filepath):
        df = pd.read_csv(filepath)
        print(f"{filename}: Shape={df.shape}, Label distribution:\n{df['label'].value_counts().to_dict()}\n")
