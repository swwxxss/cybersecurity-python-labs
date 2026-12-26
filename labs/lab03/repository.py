"""Параметризовані SQL-запити. Модуль не залежить від FastAPI."""

import logging
import sqlite3
from contextlib import closing

from labs.lab03.database import get_connection

logger = logging.getLogger("lab03.repository")

RECORD_SELECT = (
    "SELECT r.id, r.code, r.title, r.category_id, "
    "c.name AS category_name, r.value, r.status "
    "FROM records AS r JOIN categories AS c ON c.id = r.category_id"
)


class NotFoundError(Exception):
    """Запис або категорію не знайдено."""


class ConflictError(Exception):
    """Порушення унікальності або зв'язків."""


def _open() -> sqlite3.Connection:
    connection = get_connection()
    connection.row_factory = sqlite3.Row
    return connection


def _is_unique_violation(error: sqlite3.IntegrityError) -> bool:
    return "UNIQUE constraint failed" in str(error)


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    return row is not None


def _require_category(connection: sqlite3.Connection, category_id: int) -> None:
    if not _category_exists(connection, category_id):
        raise NotFoundError("Категорію не знайдено")


def _fetch_record(connection: sqlite3.Connection, record_id: int) -> dict:
    row = connection.execute(RECORD_SELECT + " WHERE r.id = ?", (record_id,)).fetchone()
    if row is None:
        raise NotFoundError("Запис не знайдено")
    return dict(row)


def _insert_record(connection: sqlite3.Connection, data: dict) -> int:
    try:
        cursor = connection.execute(
            "INSERT INTO records (code, title, category_id, value, status) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
            ),
        )
    except sqlite3.IntegrityError as error:
        if _is_unique_violation(error):
            raise ConflictError("Запис із таким code вже існує") from error
        raise
    return cursor.lastrowid


# ---------------------------------------------------------- категорії
def create_category(name: str) -> dict:
    """Створити категорію."""
    with closing(_open()) as connection:
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
            return {"id": cursor.lastrowid, "name": name}
        except sqlite3.IntegrityError as error:
            if _is_unique_violation(error):
                raise ConflictError("Категорія з такою назвою вже існує") from error
            raise


def list_categories() -> list[dict]:
    """Повернути категорії за зростанням id."""
    with closing(_open()) as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
    return [dict(row) for row in rows]


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with closing(_open()) as connection:
        try:
            with connection:
                _require_category(connection, category_id)
                used = connection.execute(
                    "SELECT COUNT(*) FROM records WHERE category_id = ?",
                    (category_id,),
                ).fetchone()[0]
                if used:
                    raise ConflictError("Категорія містить записи")
                connection.execute(
                    "DELETE FROM categories WHERE id = ?", (category_id,)
                )
        except sqlite3.IntegrityError as error:
            raise ConflictError("Категорія містить записи") from error


# ------------------------------------------------------------- записи
def create_record(data: dict) -> dict:
    """Додати запис і повернути його разом із category_name."""
    with closing(_open()) as connection, connection:
        _require_category(connection, data["category_id"])
        record_id = _insert_record(connection, data)
        return _fetch_record(connection, record_id)


def get_record(record_id: int) -> dict:
    """Отримати запис за id."""
    with closing(_open()) as connection:
        return _fetch_record(connection, record_id)


def list_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    """Список записів із фільтрами (AND) і поділом на сторінки."""
    conditions = []
    params: list = []
    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)
    sql = RECORD_SELECT
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY r.id LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    with closing(_open()) as connection:
        rows = connection.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def replace_record(record_id: int, data: dict) -> dict:
    """Повністю замінити змінювані поля запису."""
    with closing(_open()) as connection, connection:
        _fetch_record(connection, record_id)
        _require_category(connection, data["category_id"])
        try:
            connection.execute(
                "UPDATE records SET code = ?, title = ?, category_id = ?, "
                "value = ?, status = ? WHERE id = ?",
                (
                    data["code"],
                    data["title"],
                    data["category_id"],
                    data["value"],
                    data["status"],
                    record_id,
                ),
            )
        except sqlite3.IntegrityError as error:
            if _is_unique_violation(error):
                raise ConflictError("Запис із таким code вже існує") from error
            raise
        return _fetch_record(connection, record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис."""
    with closing(_open()) as connection, connection:
        _fetch_record(connection, record_id)
        connection.execute("DELETE FROM records WHERE id = ?", (record_id,))


def create_records_bulk(items: list[dict]) -> list[dict]:
    """Атомарно додати пакет записів в одній транзакції."""
    with closing(_open()) as connection, connection:
        for category_id in dict.fromkeys(i["category_id"] for i in items):
            _require_category(connection, category_id)
        ids = [_insert_record(connection, item) for item in items]
        return [_fetch_record(connection, record_id) for record_id in ids]


# ------------------------------------------------------ початкові дані
def is_database_empty() -> bool:
    """Чи порожні обидві таблиці."""
    with closing(_open()) as connection:
        total = connection.execute(
            "SELECT (SELECT COUNT(*) FROM categories) + (SELECT COUNT(*) FROM records)"
        ).fetchone()[0]
    return total == 0


def insert_seed(categories: list[dict], records: list[dict]) -> None:
    """Додати категорії з заданими id та записи однією транзакцією."""
    with closing(_open()) as connection, connection:
        connection.executemany(
            "INSERT INTO categories (id, name) VALUES (?, ?)",
            [(c["id"], c["name"]) for c in categories],
        )
        for record in records:
            _insert_record(connection, record)
