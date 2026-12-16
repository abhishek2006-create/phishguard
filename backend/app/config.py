from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DATABASE_URL = f"sqlite:///{BASE_DIR / 'phishguard.db'}"

APP_NAME = "PhishGuard API"
APP_VERSION = "1.0.0"

MAX_URL_LENGTH = 2048

ALLOWED_SCHEMAS = ["http", "https"]