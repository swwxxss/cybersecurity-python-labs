"""Консольна утиліта перегляду запису про вразливість у NVD."""

import argparse
import json
import re
import sys
from pathlib import Path

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def cve_argument(value: str) -> str:
    """Тип argparse: повний збіг із шаблоном CVE (регістр має значення)."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "очікується формат CVE-РРРР-NNNN, наприклад CVE-2021-44228"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE в NVD та застосування правила варіанта",
    )
    parser.add_argument(
        "--cve",
        required=True,
        type=cve_argument,
        help="ідентифікатор CVE, наприклад CVE-2021-44228",
    )
    parser.add_argument(
        "--input", type=Path, help="локальний JSON-файл відповіді NVD (без мережі)"
    )
    return parser


def load_response(path: Path) -> object:
    """Прочитати UTF-8 JSON-файл із відповіддю NVD."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _variant_is_valid(variant: object) -> bool:
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and 1 <= variant <= 15
    )


def _fail(message: str, code: int) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return code


class _CliError(Exception):
    """Помилка з готовим повідомленням для stderr."""


def _read_local(path: Path) -> object:
    try:
        return load_response(path)
    except OSError:
        raise _CliError("не вдалося прочитати файл відповіді.") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise _CliError("файл не є коректним UTF-8 JSON.") from None


def _fetch_remote(cve_id: str) -> object:
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.JSONDecodeError:
        raise _CliError("відповідь NVD не є коректним JSON.") from None
    except requests.exceptions.Timeout:
        raise _CliError("перевищено час очікування відповіді NVD.") from None
    except requests.exceptions.ConnectionError:
        raise _CliError("не вдалося встановити з'єднання з NVD.") from None
    except requests.exceptions.HTTPError as error:
        status = getattr(error.response, "status_code", "невідомий")
        raise _CliError(f"NVD повернув HTTP-помилку (код {status}).") from None
    except api_client.UnexpectedStatusError as error:
        raise _CliError(f"неочікуваний код відповіді ({error.status_code}).") from None
    except requests.exceptions.RequestException:
        raise _CliError("не вдалося виконати запит до NVD.") from None


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту. Коди: 0 - успіх, 1 - помилка даних, 2 - аргументи."""
    if not _variant_is_valid(VARIANT_NUMBER):
        return _fail("номер варіанта має бути цілим числом від 1 до 15.", 2)
    args = build_parser().parse_args(argv)
    try:
        if args.input is not None:
            payload = _read_local(args.input)
        else:
            payload = _fetch_remote(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except _CliError as error:
        return _fail(str(error), 1)
    except ValueError as error:
        return _fail(f"дані не пройшли перевірку: {error}.", 1)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
