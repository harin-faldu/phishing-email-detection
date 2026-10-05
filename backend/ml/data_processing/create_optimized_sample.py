import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import pandas as pd
import numpy as np
from backend.app.core.config import settings

input_csv = settings.FULL_DATASET_PATH
output_csv = settings.DATASET_PATH

print("Loading full dataset for stratified sampling...")
df = pd.read_csv(input_csv, low_memory=False)
print(f"Loaded {len(df):,} total rows.")

ham_df = df[df["label"] == 0]
phish_df = df[df["label"] == 1]

# Proportional sampling per source
ham_sampled = ham_df.groupby("source", group_keys=False).apply(
    lambda x: x.sample(n=min(len(x), int(20000 * len(x) / len(ham_df))), random_state=42),
    include_groups=False
)
if len(ham_sampled) < 20000:
    remaining_ham = ham_df.drop(ham_sampled.index)
    ham_sampled = pd.concat([ham_sampled, remaining_ham.sample(20000 - len(ham_sampled), random_state=42)])

phish_sampled = phish_df.groupby("source", group_keys=False).apply(
    lambda x: x.sample(n=min(len(x), int(20000 * len(x) / len(phish_df))), random_state=42),
    include_groups=False
)
if len(phish_sampled) < 20000:
    remaining_phish = phish_df.drop(phish_sampled.index)
    phish_sampled = pd.concat([phish_sampled, remaining_phish.sample(20000 - len(phish_sampled), random_state=42)])

balanced_df = pd.concat([ham_sampled, phish_sampled]).sample(frac=1.0, random_state=42).reset_index(drop=True)
balanced_df.to_csv(output_csv, index=False)
print(f"Saved optimized dataset to: {output_csv} ({len(balanced_df):,} rows)")
