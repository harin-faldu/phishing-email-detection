import re
import pandas as pd
import numpy as np
from scipy.sparse import hstack, csr_matrix
from sklearn.preprocessing import MaxAbsScaler
from backend.ml.features.header_features import extract_header_features
from backend.ml.features.subject_features import extract_subject_features
from backend.ml.features.url_features import extract_url_features
from backend.ml.features.nlp_features import build_tfidf_vectorizer

URL_REGEX = re.compile(r'(?:https?://|www\.)[^\s<>"\'\(\)]+', re.IGNORECASE)


class PhishingFeaturePipeline:
    """
    Unified multi-layered feature extraction pipeline combining:
    1. Header signals (including sender domain & reply-to mismatch)
    2. Subject line signals (urgency cues & uppercase ratio)
    3. URL structure signals (IP, shorteners, suspicious TLDs, double slash)
    4. NLP TF-IDF text matrix with Lemmatization
    With feature scaling to balance tabular numeric features and TF-IDF vectors.
    """
    def __init__(self, max_tfidf_features: int = 4000):
        self.vectorizer = build_tfidf_vectorizer(max_features=max_tfidf_features)
        self.scaler = MaxAbsScaler()
        self.tabular_feature_names = []
        self.is_fitted = False

    def _extract_tabular_features(self, df: pd.DataFrame) -> pd.DataFrame:
        records = []
        for _, row in df.iterrows():
            sender = row.get("sender", "")
            reply_to = row.get("reply_to", "")
            subject = row.get("subject", "")
            body = row.get("body", "")

            # URLs
            urls = row.get("urls_extracted", None)
            if urls is None:
                urls = URL_REGEX.findall(str(body)) if isinstance(body, str) else []
            elif isinstance(urls, str):
                try:
                    import ast
                    urls = ast.literal_eval(urls)
                except Exception:
                    urls = URL_REGEX.findall(urls)

            feats = {}
            feats.update(extract_header_features(sender=sender, reply_to=reply_to))
            feats.update(extract_subject_features(subject=subject))
            feats.update(extract_url_features(urls=urls))
            records.append(feats)

        df_feats = pd.DataFrame(records).fillna(0)
        return df_feats

    def fit(self, df: pd.DataFrame):
        # 1. Fit TF-IDF on combined text
        text_series = df["text_combined"].fillna("").astype(str)
        self.vectorizer.fit(text_series)

        # 2. Extract tabular features and store strict column order
        sample_tabular = self._extract_tabular_features(df)
        self.tabular_feature_names = sorted(list(sample_tabular.columns))

        # 3. Fit scaler on ordered tabular features
        df_ordered = sample_tabular[self.tabular_feature_names].astype(float)
        self.scaler.fit(df_ordered.values)

        self.is_fitted = True
        return self

    def transform(self, df: pd.DataFrame):
        if not self.is_fitted:
            raise ValueError("Feature pipeline has not been fitted yet.")

        # 1. Sparse TF-IDF matrix
        text_series = df["text_combined"].fillna("").astype(str)
        X_tfidf = self.vectorizer.transform(text_series)

        # 2. Dense tabular handcrafted features with strict column ordering
        df_tabular = self._extract_tabular_features(df)
        
        # Ensure all expected columns exist (fill missing with 0)
        for col in self.tabular_feature_names:
            if col not in df_tabular.columns:
                df_tabular[col] = 0.0

        # Enforce column order and scale features
        df_ordered = df_tabular[self.tabular_feature_names].astype(float)
        X_tabular_scaled = self.scaler.transform(df_ordered.values)
        X_tabular_csr = csr_matrix(X_tabular_scaled)

        # 3. Stack horizontally into unified CSR matrix
        X_combined = hstack([X_tabular_csr, X_tfidf]).tocsr()
        return X_combined

    def fit_transform(self, df: pd.DataFrame):
        self.fit(df)
        return self.transform(df)
