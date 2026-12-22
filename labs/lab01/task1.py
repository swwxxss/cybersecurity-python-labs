"""Аналіз надійності паролів для варіанта 10."""

import random
from collections import Counter

PASSWORDS = [
    "S0cial@Engineer",
    "basic",
    "Phish1ng@D3tect",
    "client",
    "Ransomwar3@Protect",
    "general",
    "Zero@D4y",
    "generic",
    "Bug@B0unty",
    "standard123",
]
CRITERIA = {
    "min_length": 11,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {
    "basic",
    "client",
    "general",
    "generic",
    "standard123",
    "guest",
}


def add_reused_passwords(passwords: list[str], count: int = 3) -> list[str]:
    """Return a copy with randomly selected passwords appended."""
    if not passwords:
        raise ValueError("Список паролів не може бути порожнім.")

    result = passwords.copy()
    for _ in range(count):
        result.append(passwords[random.randrange(len(passwords))])
    return result


def rate_password(
    password: str,
    criteria: dict[str, int | bool],
    forbidden_passwords: set[str],
    occurrences: int = 1,
) -> str:
    """Rate one password using the lab's security criteria."""
    min_length = int(criteria["min_length"])
    if password in forbidden_passwords or len(password) < min_length:
        return "Заборонений"

    has_digit = any(character.isdigit() for character in password)
    has_upper = any(character.isupper() for character in password)
    has_special = any(not character.isalnum() for character in password)
    has_lower = any(character.islower() for character in password)

    meets_requirements = (
        (not criteria["require_digits"] or has_digit)
        and (not criteria["require_upper"] or has_upper)
        and (not criteria["require_special"] or has_special)
    )
    if meets_requirements:
        if len(password) >= min_length + 4 and occurrences == 1:
            return "Дуже сильний"
        return "Сильний"

    character_groups = sum((has_digit, has_upper, has_special, has_lower))
    if character_groups >= 2:
        return "Середній"
    return "Слабкий"


def analyze_passwords() -> list[tuple[str, str, int]]:
    """Return each password, its rating, and its occurrence count."""
    passwords = add_reused_passwords(PASSWORDS)
    occurrences = Counter(passwords)
    return [
        (
            password,
            rate_password(
                password,
                CRITERIA,
                FORBIDDEN_PASSWORDS,
                occurrences[password],
            ),
            occurrences[password],
        )
        for password in passwords
    ]


def print_password_report() -> None:
    """Print a table with password ratings."""
    print("\nЗавдання 1. Аналіз надійності паролів")
    print(f"{'Пароль':<24} {'Оцінка':<16} {'Кількість'}")
    print("-" * 52)
    for password, rating, occurrences in analyze_passwords():
        print(f"{password:<24} {rating:<16} {occurrences}")
