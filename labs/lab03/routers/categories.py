"""Маршрути категорій."""

from typing import Annotated

from fastapi import APIRouter, Path, Response

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead, ErrorRead

router = APIRouter(prefix="/categories", tags=["categories"])


@router.get(
    "", response_model=list[CategoryRead], summary="Список категорій за зростанням id"
)
def list_categories() -> list[dict]:
    """Повернути всі категорії."""
    return repository.list_categories()


@router.post(
    "",
    response_model=CategoryRead,
    status_code=201,
    summary="Створити категорію",
    responses={409: {"model": ErrorRead, "description": "Назва вже існує"}},
)
def create_category(payload: CategoryCreate) -> dict:
    """Створити нову категорію."""
    return repository.create_category(payload.name)


@router.delete(
    "/{category_id}",
    status_code=204,
    summary="Видалити порожню категорію",
    responses={
        404: {"model": ErrorRead, "description": "Категорію не знайдено"},
        409: {"model": ErrorRead, "description": "Категорія містить записи"},
    },
)
def delete_category(
    category_id: Annotated[int, Path(gt=0, description="id категорії")],
) -> Response:
    """Видалити категорію, якщо в ній немає записів."""
    repository.delete_category(category_id)
    return Response(status_code=204)
