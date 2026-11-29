# Phishing Email Detection — Setup & Instructions

## What's in this zip
- Full backend (FastAPI + ML pipeline), **already trained** — `backend/ml/models/artifacts/phishing_detector.joblib` is included, so the app works out of the box, no training required first.
- A simple single-page frontend at `backend/app/templates/index.html`, served by the backend itself at `/`.
- Raw datasets and the big intermediate CSVs are **not** included (they're ~500MB) — only the final trained model and its metrics. See "Retraining" below if you want to regenerate them.

## 1. Run it locally

```bash
cd phishing-email-detection
pip install -r backend/requirements.txt
python3 -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```

Then open **http://localhost:8000/** — the scanner UI. API docs are at **http://localhost:8000/docs**.

If you want to try it in Google Colab instead of your own machine:
```python
!pip install -r backend/requirements.txt
!python3 -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 &
# then use ngrok or Colab's own port-forwarding to get a public URL, since Colab can't expose localhost directly
```

## 2. About the trained model (already done)

The model shipped in this zip was trained on 6 of the 7 source corpora the project originally used (CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud, SpamAssassin — ~82k raw emails, 40k balanced sample). Result: **SGD Classifier, 98.08% test accuracy, 98.09% F1, 0.997 ROC-AUC** — see `backend/ml/models/artifacts/evaluation_metrics.json`.

One dataset is missing: the **Kaggle "Phishing Email Dataset"** (`phishing_email.csv`, ~82k rows, the single largest source in the original 163,936-row corpus). It's distributed via Git LFS in the project's original repo and I couldn't fetch it from this sandbox. **This is the one thing you'll want to do yourself** if you want to match the original numbers exactly — follow the retraining steps below.

## 3. Retraining with the full dataset (do this part yourself)

### Step 1 — Get the missing dataset
Go to Kaggle and download the dataset. Search Kaggle for **"Phishing Email Dataset"** by **naserabdullahalam** (it contains `Phishing_Email.csv` with columns `text_combined`, `label`). Rename the file to exactly `phishing_email.csv`.

You already have the other 6 — they're the ones used to train the included model. If you don't have them as separate files, they can be re-extracted from `backend/ml/data/dataset_summary.json`'s source list, or re-downloaded from the same Kaggle dataset page (it bundles all 7 corpora together as one download).

### Step 2 — Put all 7 files in a `datasets/` folder at the project root
```
phishing-email-detection/
  datasets/
    CEAS_08.csv
    Enron.csv
    Ling.csv
    Nazario.csv
    Nigerian_Fraud.csv
    SpamAssasin.csv       <- note: this spelling, no double "s"
    phishing_email.csv
```

### Step 3 — Run the pipeline, in this order
```bash
pip install -r backend/requirements.txt
python3 -m backend.ml.data_processing.clean_and_merge
python3 -m backend.ml.data_processing.create_optimized_sample
python3 -m backend.ml.models.train_pipeline
```
- `clean_and_merge.py` → merges + cleans all 7 corpora into `backend/ml/data/merged_phishing_dataset.csv`, writes `dataset_summary.json`.
- `create_optimized_sample.py` → takes a balanced, stratified 40k sample → `backend/ml/data/phishing_dataset_clean_40k.csv`.
- `train_pipeline.py` → extracts features, 5-fold cross-validates 4 classifiers (Logistic Regression, SGD, Random Forest, Naive Bayes), picks the best by F1, and overwrites `backend/ml/models/artifacts/phishing_detector.joblib` + `evaluation_metrics.json`.

Takes a few minutes on a laptop CPU; no GPU needed (it's TF-IDF + linear/tree models, not deep learning).

### Step 4 — Restart the server
Nothing else to change — `predictor.py` loads whatever `.joblib` is in `artifacts/` at startup, and the frontend's "Model benchmarks" table reads `evaluation_metrics.json` live, so it'll reflect your new numbers automatically.

## 3b. VirusTotal integration (new)

Any URL found in the email, and any attachment on an uploaded `.eml`, is now also checked against VirusTotal. If VT flags either one as malicious, the verdict is forced to `PHISHING` / `CRITICAL` regardless of what the ML model alone said, and a line naming which vendor count flagged it is added to `threat_indicators` — no frontend changes needed, it just shows up in the existing list.

To turn it on, get a free API key at https://www.virustotal.com/gui/join-us (free tier: 4 requests/min, 500/day) and set it before starting the server:

```bash
# Linux/macOS
export VIRUSTOTAL_API_KEY=your_key_here
# Windows (cmd)
set VIRUSTOTAL_API_KEY=your_key_here
```

Without the key set, this is a complete no-op — nothing changes from before.

Notes:
- URLs/attachments VT hasn't seen before get submitted for scanning, but the result for a brand-new submission isn't instant — you'll see an indicator saying it was submitted; re-scan the same email a minute later to get the real verdict.
- Capped at 5 URLs per scan to stay under the free-tier rate limit.

## 4. What's left to build (unchanged from before)

- **Database / scan history** — not built at all yet. If you want persisted scan logs, you'd add SQLAlchemy + a Postgres/SQLite model and a couple of endpoints in `backend/app/api/v1/endpoints/`.
- **A richer frontend** — the included `index.html` is intentionally simple (plain HTML/CSS/JS, no build step) so it runs with zero setup. If you later want the full React/Vite dashboard the docs originally described, that's a separate, bigger build.
- **Tests** — only `tests/test_remediation.py` exists; feature extractors and the `/detect` endpoints don't have test coverage yet.
- **Deployment** — no Dockerfile/docker-compose yet.

## 5. Quick sanity check once it's running

```bash
curl http://localhost:8000/health
curl -X POST http://localhost:8000/api/v1/detect/text \
  -H "Content-Type: application/json" \
  -d '{"sender":"security@paypa1-support.com","reply_to":"verify@secure-login.ru","subject":"URGENT!!! Your account will be SUSPENDED","body":"Click here immediately: http://192.168.5.2/login"}'
```
Should return `"verdict":"PHISHING"` with a `threat_indicators` list. The UI at `/` does the same thing visually.
