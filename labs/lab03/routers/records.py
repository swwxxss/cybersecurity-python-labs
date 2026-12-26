"""Маршрути записів."""

from typing import Annotated

from fastapi import APIRouter, Body, Path, Query, Response

from labs.lab03 import repository
from labs.lab03.config import VALUE_MAX, VALUE_MIN
from labs.lab03.schemas import (
    ErrorRead,
    RecordCreate,
    RecordRead,
    RecordReplace,
    Status,
)

router = APIRouter(prefix="/records", tags=["records"])

NOT_FOUND = {"model": ErrorRead, "description": "Запис або категорію не знайдено"}
CONFLICT = {"model": ErrorRead, "description": "Дублікат code"}
RecordId = Annotated[int, Path(gt=0, description="id запису")]


@router.get("", response_model=list[RecordRead], summary="Список записів із фільтрами")
def list_records(
    category_id: Annotated[
        int | None, Query(gt=0, description="Лише записи категорії")
    ] = None,
    status: Annotated[Status | None, Query(description="Статус")] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=VALUE_MIN,
            le=VALUE_MAX,
            allow_inf_nan=False,
            description="value >= min_value (percent)",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний підрядок у title (з урахуванням регістру)",
        ),
    ] = None,
    limit: Annotated[int, Query(ge=1, le=100, description="Розмір сторінки")] = 20,
    offset: Annotated[int, Query(ge=0, description="Пропустити записів")] = 0,
) -> list[dict]:
    """Повернути записи, відсортовані за id."""
    return repository.list_records(category_id, status, min_value, q, limit, offset)


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=201,
    summary="Пакетне створення (атомарно)",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def create_records_bulk(
    records: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
) -> list[dict]:
    """Створити від 1 до 100 записів в одній транзакції."""
    return repository.create_records_bulk([r.model_dump() for r in records])


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати запис",
    responses={404: NOT_FOUND},
)
def get_record(record_id: RecordId) -> dict:
    """Повернути запис за id."""
    return repository.get_record(record_id)


@router.post(
    "",
    response_model=RecordRead,
    status_code=201,
    summary="Створити запис",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def create_record(payload: RecordCreate) -> dict:
    """Створити запис."""
    return repository.create_record(payload.model_dump())


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Замінити змінювані поля запису",
    responses={404: NOT_FOUND, 409: CONFLICT},
)
def replace_record(record_id: RecordId, payload: RecordReplace) -> dict:
    """Повністю замінити поля запису (id не змінюється)."""
    return repository.replace_record(record_id, payload.model_dump())


@router.delete(
    "/{record_id}",
    status_code=204,
    summary="Видалити запис",
    responses={404: NOT_FOUND},
)
def delete_record(record_id: RecordId) -> Response:
    """Видалити запис."""
    repository.delete_record(record_id)
    return Response(status_code=204)
