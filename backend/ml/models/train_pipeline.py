"""
Phishing Email Detection - Model Training & 5-Fold Stratified Cross-Validation Pipeline
Trains, cross-validates, and benchmarks ML classifiers on the multi-layered feature matrix.
"""

import sys
from pathlib import Path

# Add project root to sys.path dynamically
PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import os
import json
import time
import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix
)

from backend.app.core.config import settings
from backend.ml.features.feature_pipeline import PhishingFeaturePipeline


def run_training():
    data_path = settings.DATASET_PATH
    artifacts_dir = settings.ARTIFACTS_DIR
    os.makedirs(artifacts_dir, exist_ok=True)

    print("=" * 65)
    print("PHISHING DETECTION: 5-FOLD CROSS-VALIDATION & TRAINING PIPELINE")
    print("=" * 65)
    print(f"Loading training dataset from {data_path}...")

    df = pd.read_csv(data_path, low_memory=False)
    print(f"Loaded {len(df):,} records. Class balance: Ham={sum(df['label']==0)}, Phish={sum(df['label']==1)}")

    # 80/20 Train / Holdout Test Split
    df_train, df_test = train_test_split(df, test_size=0.20, random_state=42, stratify=df["label"])
    df_train = df_train.reset_index(drop=True)
    df_test = df_test.reset_index(drop=True)
    print(f"Training split: {len(df_train):,} rows | Holdout test split: {len(df_test):,} rows")

    # Fit Feature Pipeline
    print("\nExtracting & Scaling multi-layered features (Headers, Reply-To, Subject, URLs, NLP)...")
    start_time = time.time()
    pipeline = PhishingFeaturePipeline(max_tfidf_features=4000)
    X_train = pipeline.fit_transform(df_train)
    X_test = pipeline.transform(df_test)
    y_train = df_train["label"].values
    y_test = df_test["label"].values
    print(f"Feature matrix shape: Train={X_train.shape}, Test={X_test.shape} (Time: {time.time()-start_time:.2f}s)")
    print(f"Tabular features ({len(pipeline.tabular_feature_names)}): {pipeline.tabular_feature_names}")

    # Model candidates
    model_candidates = {
        "Logistic Regression (C=1.0)": LogisticRegression(
            max_iter=1000, C=1.0, class_weight="balanced", random_state=42
        ),
        "Multinomial Naive Bayes": MultinomialNB(alpha=0.1),
        "SGD Classifier (Modified Huber)": SGDClassifier(
            loss="modified_huber", max_iter=1000, class_weight="balanced", random_state=42
        ),
        "Random Forest (100 Trees)": RandomForestClassifier(
            n_estimators=100, max_depth=25, class_weight="balanced", n_jobs=-1, random_state=42
        )
    }

    # 5-Fold Stratified Cross-Validation
    print("\n" + "-" * 65)
    print("5-FOLD STRATIFIED CROSS-VALIDATION ON TRAINING SET")
    print("-" * 65)

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_results = {}

    for name, clf_class in model_candidates.items():
        print(f"\nEvaluating [{name}] across 5 folds...")
        fold_acc, fold_prec, fold_rec, fold_f1, fold_auc = [], [], [], [], []

        for fold, (train_idx, val_idx) in enumerate(skf.split(X_train, y_train), 1):
            X_f_train, X_f_val = X_train[train_idx], X_train[val_idx]
            y_f_train, y_f_val = y_train[train_idx], y_train[val_idx]

            clf_fold = getattr(clf_class, "__class__")(**clf_class.get_params())
            clf_fold.fit(X_f_train, y_f_train)

            y_f_pred = clf_fold.predict(X_f_val)
            if hasattr(clf_fold, "predict_proba"):
                y_f_proba = clf_fold.predict_proba(X_f_val)[:, 1]
                auc_score = roc_auc_score(y_f_val, y_f_proba)
            else:
                y_f_proba = clf_fold.decision_function(X_f_val)
                auc_score = roc_auc_score(y_f_val, y_f_proba)

            fold_acc.append(accuracy_score(y_f_val, y_f_pred))
            fold_prec.append(precision_score(y_f_val, y_f_pred, zero_division=0))
            fold_rec.append(recall_score(y_f_val, y_f_pred, zero_division=0))
            fold_f1.append(f1_score(y_f_val, y_f_pred, zero_division=0))
            fold_auc.append(auc_score)

        cv_results[name] = {
            "cv_f1_mean": round(float(np.mean(fold_f1)), 4),
            "cv_f1_std": round(float(np.std(fold_f1)), 4),
            "cv_accuracy_mean": round(float(np.mean(fold_acc)), 4),
            "cv_accuracy_std": round(float(np.std(fold_acc)), 4),
            "cv_precision_mean": round(float(np.mean(fold_prec)), 4),
            "cv_recall_mean": round(float(np.mean(fold_rec)), 4),
            "cv_roc_auc_mean": round(float(np.mean(fold_auc)), 4)
        }

        print(f"  -> CV F1-Score:  {np.mean(fold_f1)*100:.2f}% ± {np.std(fold_f1)*100:.2f}%")
        print(f"  -> CV Accuracy:  {np.mean(fold_acc)*100:.2f}% ± {np.std(fold_acc)*100:.2f}%")
        print(f"  -> CV Precision: {np.mean(fold_prec)*100:.2f}% | Recall: {np.mean(fold_rec)*100:.2f}%")
        print(f"  -> CV ROC-AUC:   {np.mean(fold_auc):.4f}")

    # Train best model on full training set and evaluate on holdout test set
    print("\n" + "-" * 65)
    print("HOLDOUT TEST SET EVALUATION")
    print("-" * 65)

    test_results = {}
    best_model_name = None
    best_test_f1 = 0.0
    best_model_obj = None

    for name, clf in model_candidates.items():
        t0 = time.time()
        clf.fit(X_train, y_train)
        duration = time.time() - t0

        y_pred = clf.predict(X_test)
        if hasattr(clf, "predict_proba"):
            y_proba = clf.predict_proba(X_test)[:, 1]
            auc = roc_auc_score(y_test, y_proba)
        else:
            y_proba = clf.decision_function(X_test)
            auc = roc_auc_score(y_test, y_proba)

        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        cm = confusion_matrix(y_test, y_pred).tolist()

        test_results[name] = {
            "test_accuracy": round(acc, 4),
            "test_precision": round(prec, 4),
            "test_recall": round(rec, 4),
            "test_f1_score": round(f1, 4),
            "test_roc_auc": round(auc, 4),
            "train_time_sec": round(duration, 2),
            "confusion_matrix": cm,
            "cv_metrics": cv_results[name]
        }

        print(f"[{name}]")
        print(f"  -> Test Accuracy:  {acc*100:.2f}%")
        print(f"  -> Test Precision: {prec*100:.2f}%")
        print(f"  -> Test Recall:    {rec*100:.2f}%")
        print(f"  -> Test F1-Score:  {f1*100:.2f}%")
        print(f"  -> Test ROC-AUC:   {auc:.4f}")

        if f1 > best_test_f1:
            best_test_f1 = f1
            best_model_name = name
            best_model_obj = clf

    print("\n" + "=" * 65)
    print(f"CHOSEN PRODUCTION MODEL: {best_model_name} (F1 = {best_test_f1*100:.2f}%)")
    print("=" * 65)

    # Save Best Model Artifact
    artifact_payload = {
        "pipeline": pipeline,
        "model": best_model_obj,
        "model_name": best_model_name,
        "metrics": test_results[best_model_name],
        "all_benchmarks": test_results,
        "tabular_features": pipeline.tabular_feature_names,
        "tfidf_feature_count": len(pipeline.vectorizer.get_feature_names_out()),
        "trained_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }

    joblib.dump(artifact_payload, settings.MODEL_PATH, compress=3)
    print(f"Serialized production model to: {settings.MODEL_PATH}")

    with open(settings.METRICS_PATH, "w", encoding="utf-8") as f:
        json.dump(test_results, f, indent=2)
    print(f"Saved evaluation metrics to: {settings.METRICS_PATH}")


if __name__ == "__main__":
    run_training()
