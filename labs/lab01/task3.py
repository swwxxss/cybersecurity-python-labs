"""Хешування паролів, CSV-облікові записи та журналювання входів."""

import csv
import hashlib
import json
from collections.abc import Callable
from datetime import datetime
from functools import wraps
from pathlib import Path

from shared.student import VARIANT_NUMBER

DATA_DIRECTORY = Path(__file__).parent / "data"
USERS_FILE = DATA_DIRECTORY / "users.csv"
LOG_FILE = DATA_DIRECTORY / "log.json"
MIN_PASSWORD_LENGTH = 10
PERSONAL_SALT = f"{VARIANT_NUMBER:05d}"
users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Raised when a password does not meet the variant's minimum length."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Return the SHA3-384 hex digest of the password followed by its salt."""
    if password is None or password == "":
        raise ValueError("Пароль не може бути порожнім.")
    if salt is None or salt == "":
        raise ValueError("Сіль не може бути порожньою.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів."
        )
    return hashlib.sha3_384(f"{password}{salt}".encode()).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Return a username and its salted password hash."""
    if not username:
        raise ValueError("Логін не може бути порожнім.")
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list: tuple[tuple[str, str], ...]) -> None:
    """Create the data directory and write registered users to a CSV file."""
    DATA_DIRECTORY.mkdir(parents=True, exist_ok=True)
    records = [create_user(username, password) for username, password in users_list]
    with USERS_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerows(records)


def read_users() -> list[tuple[str, str]]:
    """Read username and password-hash records from the CSV database."""
    with USERS_FILE.open("r", newline="", encoding="utf-8") as file:
        return [(row[0], row[1]) for row in csv.reader(file) if len(row) == 2]


def append_login_event(username: str, result: str) -> None:
    """Append a login event to a JSON array without recording credentials."""
    DATA_DIRECTORY.mkdir(parents=True, exist_ok=True)
    if LOG_FILE.exists():
        with LOG_FILE.open("r", encoding="utf-8") as file:
            events = json.load(file)
        if not isinstance(events, list):
            raise ValueError("Формат журналу подій має бути JSON-масивом.")
    else:
        events = []

    events.append(
        {
            "event": "login",
            "user": username,
            "result": result,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "args": [],
            "kwargs": {},
        }
    )
    with LOG_FILE.open("w", encoding="utf-8") as file:
        json.dump(events, file, ensure_ascii=False, indent=2)


def log_event(function: Callable[..., bool]) -> Callable[..., bool]:
    """Log successful and failed login attempts without saving passwords."""

    @wraps(function)
    def wrapper(*args: object, **kwargs: object) -> bool:
        username = str(kwargs.get("username", args[0] if args else ""))
        try:
            result = function(*args, **kwargs)
        except (ValidationError, ValueError):
            append_login_event(username, "failure")
            raise

        append_login_event(username, "success" if result else "failure")
        return result

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Authenticate a user against the loaded CSV database."""
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми.")

    for stored_username, stored_hash in users_db:
        if stored_username == username:
            return generate_hash(password, PERSONAL_SALT) == stored_hash
    return False


users_to_register = (
    ("student01", "DemoPass01!"),
    ("student02", "LabAccess02@"),
    ("student03", "SecureDemo03#"),
    ("student04", "PythonLab04$"),
    ("student05", "AccessTest05%"),
    ("student06", "SampleLogin06&"),
    ("student07", "Training07*"),
    ("student08", "Example08!"),
    ("student09", "Practice09@"),
    ("student10", "CyberLab10#"),
)


def print_users_table(records: list[tuple[str, str]]) -> None:
    """Print the CSV database as a table."""
    print("\nЗавдання 3. Зареєстровані користувачі")
    print(f"{'Логін':<16} Хеш SHA3-384")
    print("-" * 100)
    for username, password_hash in records:
        print(f"{username:<16} {password_hash}")


def main() -> None:
    """Create the demo database and show login outcomes."""
    global users_db

    try:
        create_users(users_to_register)
        users_db = read_users()
        print_users_table(users_db)
        print("\nУспішний вхід:", login("student01", "DemoPass01!"))
        print("Невдалий вхід:", login("student01", "WrongPassword01!"))
    except FileNotFoundError as error:
        print(f"Файл не знайдено: {error}")
    except PermissionError as error:
        print(f"Недостатньо прав для роботи з файлом: {error}")
    except OSError as error:
        print(f"Помилка введення-виведення: {error}")
    except json.JSONDecodeError as error:
        print(f"Журнал JSON пошкоджений: {error}")
    except ValidationError as error:
        print(f"Помилка перевірки пароля: {error}")
    except ValueError as error:
        print(f"Некоректні дані: {error}")
