"""Спільні фікстури: заборона мережі та синтетична відповідь NVD."""

import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE_ID = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    """Прибрати успадкований ключ і заборонити справжні запити Requests."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload():
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    with SAMPLE_PATH.open(encoding="utf-8") as file:
        return copy.deepcopy(json.load(file))


@pytest.fixture
def cve_id():
    """Ідентифікатор із синтетичного файлу."""
    return CVE_ID
