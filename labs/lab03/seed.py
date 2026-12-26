"""Початкове заповнення бази з data/seed.json."""

import json
import logging
import sqlite3
import sys
from pathlib import Path

from pydantic import ValidationError

from labs.lab03 import repository
from labs.lab03.database import BASE_DIR, initialize_database
from labs.lab03.schemas import SeedData

logger = logging.getLogger("lab03.seed")
SEED_PATH = BASE_DIR / "data" / "seed.json"


def load_seed(path: Path = SEED_PATH) -> SeedData:
    """Прочитати та перевірити seed.json."""
    return SeedData.model_validate(json.loads(path.read_text("utf-8")))


def main() -> int:
    """Заповнити порожню базу; для непорожньої нічого не змінювати."""
    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
    try:
        data = load_seed()
    except (OSError, json.JSONDecodeError, ValidationError) as error:
        logger.error("Початкові дані некоректні: %s", error)
        print("Помилка: початкові дані некоректні, базу не змінено.")
        return 1
    initialize_database()
    if not repository.is_database_empty():
        print("База вже містить дані: заповнення пропущено, змін немає.")
        return 0
    try:
        repository.insert_seed(
            [c.model_dump() for c in data.categories],
            [r.model_dump() for r in data.records],
        )
    except (sqlite3.Error, repository.ConflictError) as error:
        logger.error("Заповнення скасовано: %s", error)
        print("Помилка: заповнення скасовано, жодних змін не збережено.")
        return 1
    print(f"Додано категорій: {len(data.categories)}, записів: {len(data.records)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
