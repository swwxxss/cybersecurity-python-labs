"""Pydantic-моделі запитів і відповідей."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from labs.lab03.config import VALUE_MAX, VALUE_MIN

Status = Literal["new", "in_progress", "done"]


class CategoryCreate(BaseModel):
    """Створення категорії."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=40, examples=["network"])


class CategoryRead(BaseModel):
    """Категорія у відповіді."""

    id: int
    name: str


class RecordCreate(BaseModel):
    """Дані для створення запису (id задає база)."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40, examples=["V10-TEST"])
    title: str = Field(
        min_length=3, max_length=120, examples=["Вимірювання сервера 99"]
    )
    category_id: int = Field(gt=0, strict=True, examples=[1])
    value: float = Field(
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        strict=True,
        description="Використання ресурсу, percent (0-100)",
        examples=[85.5],
    )
    status: Status


class RecordReplace(RecordCreate):
    """Повна заміна змінюваних полів (усі поля обов'язкові)."""


class RecordRead(RecordCreate):
    """Запис у відповіді."""

    id: int
    category_name: str


class StudentRead(BaseModel):
    """Дані студента."""

    student_name: str
    group_name: str
    variant_number: int


class PingRead(BaseModel):
    """Відповідь перевірки доступності."""

    status: str


class ErrorRead(BaseModel):
    """Повідомлення про помилку."""

    detail: str


class SeedCategory(CategoryCreate):
    """Категорія з явним id у seed.json."""

    id: int = Field(gt=0, strict=True)


class SeedData(BaseModel):
    """Структура seed.json з перевіркою зв'язків."""

    model_config = ConfigDict(extra="forbid")

    categories: list[SeedCategory] = Field(min_length=1)
    records: list[RecordCreate] = Field(min_length=1)

    @model_validator(mode="after")
    def check_links(self) -> "SeedData":
        """Унікальність id, назв, кодів і існування категорій."""
        ids = [c.id for c in self.categories]
        names = [c.name for c in self.categories]
        codes = [r.code for r in self.records]
        if len(set(ids)) != len(ids) or len(set(names)) != len(names):
            raise ValueError("id та назви категорій мають бути унікальними")
        if len(set(codes)) != len(codes):
            raise ValueError("code записів мають бути унікальними")
        unknown = {r.category_id for r in self.records} - set(ids)
        if unknown:
            raise ValueError(f"невідомі category_id: {sorted(unknown)}")
        return self
