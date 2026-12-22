import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = BASE_DIR.parent
load_dotenv(ROOT_DIR / ".env")

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "development-only-change-me")
    UPLOAD_FOLDER = BASE_DIR / "uploads"
    MODEL_FOLDER = BASE_DIR / "trained_models"
    REPORT_FOLDER = BASE_DIR / "reports"
    DATABASE = BASE_DIR / "network_detector.sqlite3"
    MAX_CONTENT_LENGTH = int(os.getenv("MAX_UPLOAD_MB", "50")) * 1024 * 1024
    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin")
    ALERT_THRESHOLD = float(os.getenv("ALERT_THRESHOLD", "0.75"))
