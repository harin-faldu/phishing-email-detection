from pathlib import Path
import os


class Settings:
    # Directory paths (resolved dynamically relative to project root)
    PROJECT_ROOT: Path = Path(__file__).resolve().parents[3]
    BACKEND_DIR: Path = Path(__file__).resolve().parents[2]
    ML_DIR: Path = BACKEND_DIR / "ml"
    DATA_DIR: Path = ML_DIR / "data"
    ARTIFACTS_DIR: Path = ML_DIR / "models" / "artifacts"
    TEMPLATES_DIR: Path = BACKEND_DIR / "app" / "templates"

    # Artifact file paths
    MODEL_PATH: Path = ARTIFACTS_DIR / "phishing_detector.joblib"
    METRICS_PATH: Path = ARTIFACTS_DIR / "evaluation_metrics.json"
    DATASET_PATH: Path = DATA_DIR / "phishing_dataset_clean_40k.csv"
    FULL_DATASET_PATH: Path = DATA_DIR / "merged_phishing_dataset.csv"

    # API & Security settings
    API_V1_PREFIX: str = "/api/v1"
    PROJECT_NAME: str = "CyberShield AI - Phishing Threat Detection API"
    VERSION: str = "1.1.0"
    
    # CORS Origin Allowlist
    CORS_ORIGINS: list = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000"
    ]

    # Payload & Rate limits
    MAX_BODY_CHARS: int = 50_000
    MAX_FILE_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB

    # VirusTotal (optional - checks go silent/no-op if unset)
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")


settings = Settings()
