# 🛡️ Phishing Email Threat Intelligence & Detection System

## 1. Project Overview & Objective
Phishing attacks remain the #1 initial attack vector in enterprise and individual cybersecurity breaches. This platform provides an end-to-end, multi-layered machine learning and natural language processing (NLP) system to detect phishing, credential-harvesting, and social engineering attacks across email headers, subjects, bodies, and embedded URLs in real-time.

---

## 2. System Architecture

```
                 ┌────────────────────────────────┐
                 │       Email Raw Input          │
                 │ (.eml / MIME / Text / API POST)│
                 └───────────────┬────────────────┘
                                 │
                                 ▼
                 ┌────────────────────────────────┐
                 │   MIME & Email Parser Service  │
                 └───────────────┬────────────────┘
                                 │
             ┌───────────────────┼───────────────────┐
             ▼                   ▼                   ▼
     ┌───────────────┐   ┌───────────────┐   ┌───────────────┐
     │Header Analysis│   │ NLP & Body    │   │ URL Threat    │
     │ - From/ReplyTo│   │ - Urgency kw  │   │ - IP in Host  │
     │ - Free Email  │   │ - Casing/Syms │   │ - Subdomains  │
     │ - Domain typos│   │ - TF-IDF repr │   │ - Shorteners  │
     └───────┬───────┘   └───────┬───────┘   └───────┬───────┘
             │                   │                   │
             └───────────────────┼───────────────────┘
                                 │
                                 ▼
                 ┌────────────────────────────────┐
                 │  Unified Feature Matrix (X)    │
                 └───────────────┬────────────────┘
                                 │
                                 ▼
                 ┌────────────────────────────────┐
                 │    ML Classification Engine    │
                 │ (Ensemble / Logistic / XGBoost)│
                 └───────────────┬────────────────┘
                                 │
                                 ▼
                 ┌────────────────────────────────┐
                 │       Inference & Verdict      │
                 │   [PHISHING] or [LEGITIMATE]   │
                 │ Confidence Score: 0.0% - 100%  │
                 └───────────────┬────────────────┘
                                 │
                                 ▼
                 ┌────────────────────────────────┐
                 │   Explainable Threat Report    │
                 │  - Risk indicator breakdown    │
                 │  - Suspicious links list       │
                 │  - Header impersonation alert  │
                 └────────────────────────────────┘
```

---

## 3. Technology Stack

### Backend & Machine Learning
- **Language**: Python 3.12+
- **API Framework**: FastAPI, Uvicorn, Pydantic V2
- **ML / NLP Libraries**: `scikit-learn`, `numpy`, `pandas`, `nltk`, `beautifulsoup4`, `joblib`
- **Data Storage**: PostgreSQL / MySQL (for scan history & threat logs)

### Frontend
- **Framework**: React (Vite)
- **Styling**: Modern Cyber Dark Mode (Vanilla CSS / Glassmorphism)
- **Visuals**: Threat gauges, radar feature charts, risk heatmaps, interactive .eml drag-and-drop

---

## 4. Multi-Layered Feature Engineering

| Layer | Extracted Signals | Rationale in Cybersecurity |
| :--- | :--- | :--- |
| **A. Header Features** | `reply_to_mismatch`, `from_domain_mismatch`, `free_email_provider`, `domain_entropy` | Phishers spoof display names while redirecting responses to rogue inboxes |
| **B. Subject Features** | `subject_length`, `uppercase_ratio`, `exclamation_count`, `urgent_keywords_count` | Urgency, fear-induction, and authority cues designed to force hasty clicks |
| **C. NLP Body Features** | HTML tag stripping, tokenization, lemmatization, N-gram TF-IDF representations | Identifies semantic patterns like credential reset lures, fake invoice narratives |
| **D. URL Features** | `has_ip_address`, `url_length`, `subdomain_depth`, `has_at_symbol`, `suspicious_tld`, `is_shortened` | Malicious hosting patterns, typo-squatting, obfuscated redirection chains |

---

## 5. API Reference

| Endpoint | Method | Input | Description |
| :--- | :--- | :--- | :--- |
| `/api/v1/detect/text` | `POST` | `{"sender", "reply_to", "subject", "body", "urls"}` | Real-time multi-layered analysis with dynamic NLP explainability |
| `/api/v1/detect/file` | `POST` | Multipart `.eml` / `.txt` file | MIME parser extracting From, Reply-To, Subject, HTML/text & URLs |
| `/api/v1/detect/url` | `POST` | `{"url": "..."}` | Standalone URL threat analysis (IP, shorteners, high-risk TLDs) |
| `/api/v1/metrics` | `GET` | None | Returns 5-fold cross-validation and holdout evaluation benchmark data |
| `/health` | `GET` | None | Service liveness & version health check |
| `/` | `GET` | Browser Request | Built-in interactive CyberShield Threat Intelligence Scanner UI |

---

## 6. Model Benchmarks (5-Fold Stratified Cross-Validation)

| Model | CV F1-Score | CV Accuracy | Test Accuracy | Test F1-Score | Test ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 🥇 **SGD Classifier (Modified Huber)** | **98.20% ± 0.16%** | **98.19% ± 0.16%** | **98.12%** | **98.13%** | **0.9976** |
| 🥈 **Logistic Regression (C=1.0)** | 97.80% ± 0.22% | 97.79% ± 0.22% | 97.54% | 97.55% | 0.9974 |
| 🥉 **Random Forest (100 Trees)** | 95.99% ± 0.27% | 95.91% ± 0.27% | 95.70% | 95.80% | 0.9929 |
| **Multinomial Naive Bayes** | 94.72% ± 0.29% | 94.88% ± 0.28% | 94.73% | 94.56% | 0.9920 |

---

## 7. Development Roadmap Status

- [x] **Phase 0: Workspace Architecture & Repository Setup**
- [x] **Phase 1: Multi-Corpus Data Cleaning, Harmonization & Stratified Sampling**
  - Standardized CEAS_08, Enron, Ling, Nazario, Nigerian Fraud, SpamAssassin, and Kaggle corpora
  - Reply-To extraction, HTML entity stripping, deduplication, and stratified sampling (40k balanced dataset)
- [x] **Phase 2: Multi-Layered Feature Engineering & Scaling**
  - Implemented `header_features.py` (Reply-To mismatch, free mail, entropy), `subject_features.py` (urgency), `url_features.py` (IP, shorteners, TLDs, double-slash), `nlp_features.py` (lemmatization & TF-IDF)
  - Unified `feature_pipeline.py` with `MaxAbsScaler` and enforced column ordering
- [x] **Phase 3: 5-Fold Stratified Cross-Validation & Model Serialization**
  - Benchmarked 4 classifiers across 5 folds; serialized best production model (`phishing_detector.joblib`)
- [x] **Phase 4: Hardened FastAPI Microservice & Parsing Engine**
  - Centralized `Settings` configuration, CORS allowlist, threadpool execution for CPU inference, sanitized error handling
- [ ] **Phase 5: React Cybersecurity Dashboard & Live Scanner**
  - Standalone React frontend connecting to the backend REST API

  - Live inspection UI, interactive breakdown, history feed
