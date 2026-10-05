"""
Phishing Email Detection Platform - Phase 1: Data Cleaning & Merging Pipeline
Combines multiple corpora into a unified, cleaned, deduplicated dataset with dynamic paths.
"""

import sys
from pathlib import Path

# Add project root to sys.path dynamically
PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import re
import html
import json
import logging
import pandas as pd
import numpy as np

from backend.app.core.config import settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

URL_REGEX = re.compile(r'(?:https?://|www\.)[^\s<>"\'\(\)]+', re.IGNORECASE)
HTML_TAG_REGEX = re.compile(r'<[^>]+>')
WHITESPACE_REGEX = re.compile(r'\s+')


def extract_urls(text: str) -> list:
    """Extract all URLs from text."""
    if not isinstance(text, str) or not text:
        return []
    return URL_REGEX.findall(text)


def clean_text(text: str) -> str:
    """Clean raw text: decode HTML entities, remove tags, normalize whitespace."""
    if not isinstance(text, str) or not text:
        return ""
    text = html.unescape(text)
    text = HTML_TAG_REGEX.sub(' ', text)
    text = WHITESPACE_REGEX.sub(' ', text)
    return text.strip()


def load_and_standardize_dataset(filepath: str, filename: str) -> pd.DataFrame:
    """Load a single raw dataset and standardize to uniform schema including reply_to."""
    logger.info(f"Processing {filename}...")
    df_raw = pd.read_csv(filepath, low_memory=False)

    if filename == "CEAS_08.csv":
        df = pd.DataFrame({
            "sender": df_raw["sender"].fillna("").astype(str),
            "receiver": df_raw["receiver"].fillna("").astype(str),
            "reply_to": df_raw["sender"].fillna("").astype(str),  # Fallback to sender if no explicit reply_to
            "date": df_raw["date"].fillna("").astype(str),
            "subject": df_raw["subject"].fillna("").astype(str),
            "body": df_raw["body"].fillna("").astype(str),
            "label": pd.to_numeric(df_raw["label"], errors="coerce").fillna(0).astype(int),
            "source": "ceas_08"
        })
    elif filename == "Enron.csv":
        df = pd.DataFrame({
            "sender": "",
            "receiver": "",
            "reply_to": "",
            "date": "",
            "subject": df_raw["subject"].fillna("").astype(str),
            "body": df_raw["body"].fillna("").astype(str),
            "label": pd.to_numeric(df_raw["label"], errors="coerce").fillna(0).astype(int),
            "source": "enron"
        })
    elif filename == "Ling.csv":
        df = pd.DataFrame({
            "sender": "",
            "receiver": "",
            "reply_to": "",
            "date": "",
            "subject": df_raw["subject"].fillna("").astype(str),
            "body": df_raw["body"].fillna("").astype(str),
            "label": pd.to_numeric(df_raw["label"], errors="coerce").fillna(0).astype(int),
            "source": "ling"
        })
    elif filename == "Nazario.csv":
        df = pd.DataFrame({
            "sender": df_raw["sender"].fillna("").astype(str),
            "receiver": df_raw["receiver"].fillna("").astype(str),
            "reply_to": "",
            "date": df_raw["date"].fillna("").astype(str),
            "subject": df_raw["subject"].fillna("").astype(str),
            "body": df_raw["body"].fillna("").astype(str),
            "label": 1,
            "source": "nazario"
        })
    elif filename == "Nigerian_Fraud.csv":
        df = pd.DataFrame({
            "sender": df_raw["sender"].fillna("").astype(str),
            "receiver": df_raw["receiver"].fillna("").astype(str),
            "reply_to": "",
            "date": df_raw["date"].fillna("").astype(str),
            "subject": df_raw["subject"].fillna("").astype(str),
            "body": df_raw["body"].fillna("").astype(str),
            "label": 1,
            "source": "nigerian_fraud"
        })
    elif filename == "SpamAssasin.csv":
        df = pd.DataFrame({
            "sender": df_raw["sender"].fillna("").astype(str),
            "receiver": df_raw["receiver"].fillna("").astype(str),
            "reply_to": "",
            "date": df_raw["date"].fillna("").astype(str),
            "subject": df_raw["subject"].fillna("").astype(str),
            "body": df_raw["body"].fillna("").astype(str),
            "label": pd.to_numeric(df_raw["label"], errors="coerce").fillna(0).astype(int),
            "source": "spam_assassin"
        })
    elif filename == "phishing_email.csv":
        df = pd.DataFrame({
            "sender": "",
            "receiver": "",
            "reply_to": "",
            "date": "",
            "subject": "",
            "body": df_raw["text_combined"].fillna("").astype(str),
            "label": pd.to_numeric(df_raw["label"], errors="coerce").fillna(0).astype(int),
            "source": "phishing_email_kaggle"
        })
    else:
        return pd.DataFrame()

    logger.info(f"Loaded {len(df)} rows from {filename}.")
    return df


def run_pipeline():
    datasets_dir = settings.PROJECT_ROOT / "datasets"
    output_dir = settings.DATA_DIR
    os.makedirs(output_dir, exist_ok=True)

    email_files = [
        "CEAS_08.csv",
        "Enron.csv",
        "Ling.csv",
        "Nazario.csv",
        "Nigerian_Fraud.csv",
        "SpamAssasin.csv",
        "phishing_email.csv"
    ]

    all_dfs = []
    for filename in email_files:
        filepath = datasets_dir / filename
        if filepath.exists():
            df = load_and_standardize_dataset(str(filepath), filename)
            if not df.empty:
                all_dfs.append(df)

    logger.info("Concatenating all datasets...")
    merged_df = pd.concat(all_dfs, ignore_index=True)
    total_raw_rows = len(merged_df)
    logger.info(f"Total raw merged records: {total_raw_rows:,}")

    # 1. Clean Subject and Body text
    logger.info("Cleaning subject and body text...")
    merged_df["subject_clean"] = merged_df["subject"].apply(clean_text)
    merged_df["body_clean"] = merged_df["body"].apply(clean_text)

    # 2. Extract combined text for NLP
    logger.info("Generating combined text...")
    merged_df["text_combined"] = (
        merged_df["subject_clean"] + " " + merged_df["body_clean"]
    ).str.strip()

    # 3. Extract URL counts & URLs
    logger.info("Extracting URLs and URL counts...")
    merged_df["urls_extracted"] = merged_df["body"].apply(extract_urls)
    merged_df["url_count"] = merged_df["urls_extracted"].apply(len)
    merged_df["has_urls"] = (merged_df["url_count"] > 0).astype(int)

    # 4. Remove empty / invalid records
    logger.info("Filtering out empty / degenerate records...")
    valid_mask = merged_df["text_combined"].str.len() > 10
    filtered_df = merged_df[valid_mask].copy()

    # 5. Deduplication
    logger.info("Deduplicating on text_combined...")
    deduped_df = filtered_df.drop_duplicates(subset=["text_combined", "label"]).reset_index(drop=True)
    total_clean_rows = len(deduped_df)

    # 6. Reorder and select columns
    final_cols = [
        "sender",
        "receiver",
        "reply_to",
        "date",
        "subject_clean",
        "body_clean",
        "text_combined",
        "url_count",
        "has_urls",
        "label",
        "source"
    ]
    deduped_df = deduped_df[final_cols].rename(columns={
        "subject_clean": "subject",
        "body_clean": "body"
    })

    # Summary metrics
    label_dist = deduped_df["label"].value_counts().to_dict()
    source_dist = deduped_df["source"].value_counts().to_dict()

    summary = {
        "total_raw_records": total_raw_rows,
        "total_clean_records": total_clean_rows,
        "label_distribution": {
            "legitimate_ham_0": int(label_dist.get(0, 0)),
            "phishing_spam_1": int(label_dist.get(1, 0))
        },
        "source_distribution": {k: int(v) for k, v in source_dist.items()}
    }

    # Save to CSV
    output_csv = settings.FULL_DATASET_PATH
    logger.info(f"Saving merged dataset to {output_csv}...")
    deduped_df.to_csv(output_csv, index=False)

    summary_json = output_dir / "dataset_summary.json"
    with open(summary_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    logger.info(f"Dataset summary saved to {summary_json}")


if __name__ == "__main__":
    run_pipeline()
