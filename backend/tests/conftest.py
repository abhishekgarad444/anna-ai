import os
import sys
import tempfile
from pathlib import Path

# Isolate the database BEFORE importing the app.
_tmp = tempfile.mkdtemp(prefix="anna-ai-tests-")
os.environ["ANNA_AI_DATABASE_PATH"] = str(Path(_tmp) / "test.db")
os.environ["ANNA_AI_RATE_LIMIT_PER_MINUTE"] = "100000"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app


@pytest.fixture(scope="session", autouse=True)
def _init():
    db.init_db()


@pytest.fixture()
def client():
    return TestClient(app)
