"""Класи користувача, адміністратора, сеансу й аудиту."""

import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import ClassVar

PBKDF2_ITERATIONS = 600_000
SALT_SIZE = 16
SESSION_TIMEOUT_SEC = 900

EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)

ACTION_LOGIN_SUCCESS = "login_success"
ACTION_LOGIN_FAILURE = "login_failure"
ACTION_LOGOUT = "logout"


def utc_now() -> datetime:
    """Повертає поточний час UTC із часовим поясом."""
    return datetime.now(UTC)


class User:
    """Користувач системи з паролем у вигляді PBKDF2-хешу."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        password: str,
        active: bool = True,
    ) -> None:
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.__password_hash = b""
        self.__password_salt = b""
        self.set_password(password)

    @property
    def email(self) -> str:
        """Електронна адреса користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def __derive(password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )

    def set_password(self, password: str) -> None:
        """Створює випадкову сіль і зберігає хеш пароля."""
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль має бути непорожнім рядком.")
        self.__password_salt = os.urandom(SALT_SIZE)
        self.__password_hash = self.__derive(password, self.__password_salt)

    def check_password(self, password: str) -> bool:
        """Перевіряє пароль без порівняння хешів зі звичайним оператором."""
        if not isinstance(password, str):
            return False
        candidate = self.__derive(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Деактивує користувача."""
        self.active = False

    def __str__(self) -> str:
        state = "active" if self.active else "inactive"
        return (
            f"User(username={self.username}, email={self.email}, "
            f"role={self.role}, {state})"
        )


class Admin(User):
    """Користувач із додатковими дозволами адміністратора."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        password: str,
        active: bool = True,
        permissions: set[str] | list[str] | None = None,
    ) -> None:
        super().__init__(username, email, role, password, active)
        self.permissions = set(permissions) if permissions is not None else set()

    def grant_permission(self, permission: str) -> None:
        """Додає дозвіл."""
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Забирає дозвіл, якщо він є."""
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевіряє наявність дозволу."""
        return permission in self.permissions

    def __str__(self) -> str:
        permissions = ", ".join(sorted(self.permissions)) or "-"
        return f"Admin[{super().__str__()}, permissions={{{permissions}}}]"


class Session:
    """Сеанс користувача з часом UTC."""

    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.login_time = utc_now()
        self.last_activity = self.login_time

    def touch(self) -> None:
        """Оновлює час останньої активності."""
        self.last_activity = utc_now()

    def is_active(self, timeout_sec: int) -> bool:
        """Перевіряє, чи не минув тайм-аут сеансу."""
        if not isinstance(timeout_sec, int):
            raise TypeError("timeout_sec має бути цілим числом.")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним.")
        return utc_now() - self.last_activity <= timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditEntry:
    """Незмінний запис аудиту."""

    timestamp: datetime
    username: str
    action: str


class AuditLog:
    """Зберігає дії користувачів без паролів."""

    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        """Додає запис із часом UTC."""
        self.entries.append(AuditEntry(utc_now(), username, action))

    def show_all(self) -> None:
        """Виводить записи аудиту."""
        for entry in self.entries:
            stamp = entry.timestamp.strftime("%Y-%m-%d %H:%M:%S")
            print(f"{stamp} UTC | {entry.username:<12} | {entry.action}")


class UserAccount:
    """Об'єднує користувача, сеанс і журнал аудиту."""

    _ALLOWED: ClassVar[dict[str, tuple[type, ...]]] = {
        "user": (User,),
        "session": (Session, type(None)),
        "audit": (AuditLog,),
    }

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        if not isinstance(user, User):
            raise TypeError("user має бути об'єктом User.")
        if session is not None and not isinstance(session, Session):
            raise TypeError("session має бути об'єктом Session або None.")
        if audit is not None and not isinstance(audit, AuditLog):
            raise TypeError("audit має бути об'єктом AuditLog.")
        self.user = user
        self.session = session
        self.audit = audit if audit is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        """Створює сеанс лише після успішної автентифікації."""
        authenticated = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if not authenticated:
            self.audit.add_log(username, ACTION_LOGIN_FAILURE)
            return False

        self.session = Session(ip)
        self.session.touch()
        self.audit.add_log(username, ACTION_LOGIN_SUCCESS)
        return True

    def is_authenticated(self) -> bool:
        """Перевіряє користувача й термін дії сеансу без його подовження."""
        return (
            self.user.active
            and self.session is not None
            and self.session.is_active(SESSION_TIMEOUT_SEC)
        )

    def logout(self) -> None:
        """Завершує сеанс і записує вихід в аудит."""
        if self.session is not None:
            self.audit.add_log(self.user.username, ACTION_LOGOUT)
            self.session = None

    def __getitem__(self, key: str) -> User | Session | AuditLog | None:
        if key not in self._ALLOWED:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value: object) -> None:
        if key not in self._ALLOWED:
            raise KeyError(key)
        if not isinstance(value, self._ALLOWED[key]):
            raise TypeError(f"Недопустимий тип для {key!r}: {type(value).__name__}")
        setattr(self, key, value)


def demo() -> None:
    """Показує роботу класів і перевірок."""
    admin = Admin(
        "oksana",
        "oksana_admin@example.com",
        "admin",
        "DemoPassword!2026",
        permissions={"read"},
    )
    account = UserAccount(admin)

    print("=== Завдання 1. Демонстрація ООП ===")
    print(admin)
    print("Успішний вхід:", account.login("oksana", "DemoPassword!2026", "127.0.0.1"))
    print("Невдалий вхід:", account.login("oksana", "wrong-password", "127.0.0.1"))
    print("Автентифіковано:", account.is_authenticated())

    admin.email = "oksana_new@example.org"
    try:
        admin.email = "неправильна адреса"
    except ValueError as error:
        print("Email відхилено:", error)

    admin.grant_permission("delete_users")
    print("Має дозвіл delete_users:", admin.has_permission("delete_users"))
    print("Користувач через account['user']:", account["user"].username)

    if account.session is not None:
        account.session.last_activity = utc_now() - timedelta(
            seconds=SESSION_TIMEOUT_SEC + 1
        )
    print("Сеанс після тайм-ауту:", account.is_authenticated())
    account.logout()
    print("Записи аудиту:")
    account.audit.show_all()
