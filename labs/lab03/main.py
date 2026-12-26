"""FastAPI-застосунок ЛР №3 (варіант 10)."""

import logging
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from labs.lab03 import config, repository
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingRead, StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
logger = logging.getLogger("lab03.api")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Створити відсутні таблиці під час запуску."""
    initialize_database()
    yield


app = FastAPI(
    title=config.APP_TITLE,
    description=config.APP_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)
app.include_router(categories.router)
app.include_router(records.router)


@app.exception_handler(repository.NotFoundError)
def handle_not_found(_request: Request, error: Exception) -> JSONResponse:
    """404 для відсутніх записів і категорій."""
    return JSONResponse(status_code=404, content={"detail": str(error)})


@app.exception_handler(repository.ConflictError)
def handle_conflict(_request: Request, error: Exception) -> JSONResponse:
    """409 для дублікатів і непорожніх категорій."""
    return JSONResponse(status_code=409, content={"detail": str(error)})


@app.exception_handler(sqlite3.Error)
def handle_sqlite_error(_request: Request, error: Exception) -> JSONResponse:
    """500 без технічних подробиць; деталі йдуть у журнал."""
    logger.error("Помилка SQLite: %s", error, exc_info=error)
    return JSONResponse(
        status_code=500, content={"detail": "Внутрішня помилка сервера"}
    )


@app.get(
    "/ping",
    response_model=PingRead,
    tags=["service"],
    summary="Перевірка доступності API",
)
def ping() -> dict:
    """Повернути {"status": "ok"}."""
    return {"status": "ok"}


@app.get(
    "/student", response_model=StudentRead, tags=["service"], summary="Дані студента"
)
def student() -> dict:
    """Повернути дані з shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
