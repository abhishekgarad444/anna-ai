"""Environment-based configuration. No secrets are hardcoded."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
PROJECT_ROOT = BASE_DIR.parent

HOST = os.getenv("ANNA_AI_HOST", "0.0.0.0")
PORT = int(os.getenv("ANNA_AI_PORT", "8000"))
DATABASE_PATH = os.getenv(
    "ANNA_AI_DATABASE_PATH", str(BASE_DIR / "data" / "anna_ai.db")
)
SCAN_TIMEOUT_SECONDS = float(os.getenv("ANNA_AI_SCAN_TIMEOUT_SECONDS", "10"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("ANNA_AI_RATE_LIMIT_PER_MINUTE", "30"))
MAX_RESPONSE_BYTES = int(os.getenv("ANNA_AI_MAX_RESPONSE_BYTES", "1048576"))  # 1 MiB

# Optional AI provider (OpenAI-compatible). Empty provider => offline rule-based assistant.
AI_PROVIDER = os.getenv("ANNA_AI_AI_PROVIDER", "")
AI_API_KEY = os.getenv("ANNA_AI_AI_API_KEY", "")
AI_API_BASE = os.getenv("ANNA_AI_AI_API_BASE", "")
AI_MODEL = os.getenv("ANNA_AI_AI_MODEL", "")

FRONTEND_DIR = PROJECT_ROOT / "frontend"
