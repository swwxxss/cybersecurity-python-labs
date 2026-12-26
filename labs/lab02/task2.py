"""Аналіз термінів дії SSL/TLS-сертифікатів, варіант 10."""

import argparse
import csv
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("cert_monitor")

STATUS_OK = "OK"
STATUS_WARNING = "WARNING"
STATUS_EXPIRED = "EXPIRED"
MIN_RSA_KEY_LENGTH = 2048

WEAK_SIGNATURE = re.compile(r"md[245]|sha-?1(?!\d)", re.IGNORECASE)
DATE_FORMATS = ("%Y-%m-%d", "%d.%m.%Y", "%Y/%m/%d")
REPORT_FIELDS = (
    "domain",
    "issuer",
    "valid_to",
    "days_left",
    "status",
    "signature_alg",
    "key_length",
    "weak",
)
FIELD_ALIASES = {
    "domain": ("domain", "host", "hostname"),
    "issuer": ("issuer",),
    "valid_from": ("validfrom", "notbefore"),
    "valid_to": ("validto", "notafter"),
    "key_length": ("keylength", "keysize", "keybits"),
    "signature_alg": ("signaturealg", "signaturealgorithm", "sigalg"),
}


@dataclass
class Certificate:
    """Дані сертифіката та результат його перевірки."""

    domain: str
    issuer: str
    valid_from: date
    valid_to: date
    key_length: int
    signature_alg: str
    days_left: int = 0
    status: str = STATUS_OK
    weak: bool = False


def parse_date(value: Any) -> date:
    """Розбирає дату ISO або підтримуваного альтернативного формату."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value

    text = str(value).strip()
    try:
        return datetime.fromisoformat(text).date()
    except ValueError:
        for date_format in DATE_FORMATS:
            try:
                return datetime.strptime(text, date_format).date()
            except ValueError:
                continue
    raise ValueError(f"невідомий формат дати: {value!r}")


def _pick(record: dict[str, Any], field: str) -> Any:
    normalized = {
        re.sub(r"[\s_-]", "", key).lower(): value
        for key, value in record.items()
        if isinstance(key, str)
    }
    for alias in FIELD_ALIASES[field]:
        if alias in normalized:
            return normalized[alias]
    raise KeyError(field)


def parse_record(record: dict[str, Any]) -> Certificate:
    """Перетворює запис JSON на об'єкт Certificate."""
    try:
        domain = str(_pick(record, "domain")).strip()
        issuer = str(_pick(record, "issuer")).strip()
        valid_from = parse_date(_pick(record, "valid_from"))
        valid_to = parse_date(_pick(record, "valid_to"))
        key_length = int(_pick(record, "key_length"))
        signature_alg = str(_pick(record, "signature_alg")).strip()
    except KeyError as error:
        raise ValueError(f"відсутнє поле {error.args[0]!r}") from error
    except (TypeError, OverflowError) as error:
        raise ValueError("некоректне значення поля сертифіката") from error

    if not domain or not issuer or not signature_alg:
        raise ValueError(
            "domain, issuer та signature algorithm не можуть бути порожніми"
        )
    if key_length <= 0:
        raise ValueError("key length має бути додатним числом")
    if valid_from > valid_to:
        raise ValueError("valid_from не може бути пізніше valid_to")

    return Certificate(
        domain=domain,
        issuer=issuer,
        valid_from=valid_from,
        valid_to=valid_to,
        key_length=key_length,
        signature_alg=signature_alg,
    )


def load_certificates(path: Path) -> list[Certificate]:
    """Читає JSON і пропускає некоректні окремі записи."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("certificates")
    if not isinstance(data, list):
        raise TypeError("JSON має містити список сертифікатів.")

    certificates = []
    for number, record in enumerate(data, start=1):
        if not isinstance(record, dict):
            logger.warning("Запис #%d пропущено: очікувався JSON-об'єкт", number)
            continue
        try:
            certificates.append(parse_record(record))
        except (ValueError, TypeError, AttributeError) as error:
            logger.warning("Запис #%d пропущено: %s", number, error)
    return certificates


def evaluate(cert: Certificate, today: date, days_warning: int) -> None:
    """Визначає залишок днів, статус і слабкі параметри сертифіката."""
    cert.days_left = (cert.valid_to - today).days
    if cert.days_left < 0:
        cert.status = STATUS_EXPIRED
    elif cert.days_left <= days_warning:
        cert.status = STATUS_WARNING
    else:
        cert.status = STATUS_OK

    weak_key = (
        "RSA" in cert.signature_alg.upper() and cert.key_length < MIN_RSA_KEY_LENGTH
    )
    cert.weak = bool(WEAK_SIGNATURE.search(cert.signature_alg)) or weak_key


def print_table(certificates: list[Certificate]) -> None:
    """Виводить таблицю результатів аналізу."""
    print(
        f"{'Domain':<24} {'Issuer':<16} {'Days Left':<12} {'Status':<10} Signature Alg"
    )
    print("-" * 88)
    for cert in certificates:
        signature = cert.signature_alg + (" (WEAK)" if cert.weak else "")
        print(
            f"{cert.domain:<24} {cert.issuer:<16} "
            f"{cert.days_left:<12} {cert.status:<10} {signature}"
        )


def save_report(
    certificates: list[Certificate],
    issuers: Counter[str],
    path: Path,
    report_format: str,
    days_warning: int,
) -> None:
    """Зберігає результати у CSV або JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for cert in certificates:
        row = asdict(cert)
        row["valid_to"] = cert.valid_to.isoformat()
        rows.append({field: row[field] for field in REPORT_FIELDS})

    if report_format == "json":
        report = {
            "generated_at": datetime.now(UTC).isoformat(),
            "days_warning": days_warning,
            "issuers": dict(issuers),
            "certificates": rows,
        }
        path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return

    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=REPORT_FIELDS)
        writer.writeheader()
        writer.writerows(rows)


def non_negative_int(value: str) -> int:
    """Парсить невід'ємне ціле число для argparse."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("потрібне ціле число") from error
    if number < 0:
        raise argparse.ArgumentTypeError("значення має бути >= 0")
    return number


def iso_date(value: str) -> date:
    """Перевіряє дату формату YYYY-MM-DD для argparse."""
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Додає аргументи команди analyze."""
    parser.add_argument(
        "--certs-data",
        required=True,
        type=Path,
        help="шлях до JSON із сертифікатами",
    )
    parser.add_argument(
        "--days-warning",
        type=non_negative_int,
        default=30,
        help="попередження за N днів (типово: 30)",
    )
    parser.add_argument(
        "--output-report",
        type=Path,
        help="шлях до звіту (типово: поруч із вхідним файлом)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "csv"),
        default="csv",
        help="формат звіту (типово: csv)",
    )
    parser.add_argument(
        "--today",
        type=iso_date,
        help="дата YYYY-MM-DD для відтворюваного аналізу",
    )


def run(args: argparse.Namespace) -> int:
    """Виконує аналіз і повертає код завершення."""
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        stream=sys.stdout,
        force=True,
    )
    path: Path = args.certs_data
    logger.info("Loading SSL certificates data from %s...", path)

    try:
        certificates = load_certificates(path)
    except FileNotFoundError:
        logger.error("Файл не знайдено: %s", path)
        return 2
    except PermissionError:
        logger.error("Немає прав на читання: %s", path)
        return 2
    except json.JSONDecodeError as error:
        logger.error("Некоректний JSON у %s: %s", path, error)
        return 2
    except (OSError, TypeError, ValueError) as error:
        logger.error("Не вдалося прочитати дані сертифікатів: %s", error)
        return 2

    today = args.today or datetime.now(UTC).date()
    for cert in certificates:
        evaluate(cert, today, args.days_warning)
    certificates.sort(key=lambda cert: cert.days_left)

    logger.info("Audited %d domain certificates.", len(certificates))
    print("\n=== Certificate Expiry & Safety Status ===")
    print_table(certificates)

    issuers = Counter(cert.issuer for cert in certificates)
    print("\n=== Issuer Statistics ===")
    for issuer, count in issuers.most_common():
        print(f"{issuer:<16}: {count}")

    expired = [cert for cert in certificates if cert.status == STATUS_EXPIRED]
    expiring = [cert for cert in certificates if cert.status == STATUS_WARNING]
    weak = [cert for cert in certificates if cert.weak]
    if expired or expiring:
        logger.warning(
            "%d certificate(s) EXPIRED! %d certificate(s) expiring within %d days!",
            len(expired),
            len(expiring),
            args.days_warning,
        )
    for cert in weak:
        logger.warning(
            "Weak signature/key: %s (%s, %d bit)",
            cert.domain,
            cert.signature_alg,
            cert.key_length,
        )

    output = args.output_report or path.parent / f"ssl_expiry_report.{args.format}"
    try:
        save_report(certificates, issuers, output, args.format, args.days_warning)
    except OSError as error:
        logger.error("Не вдалося зберегти звіт: %s", error)
        return 2
    logger.info("Report saved to %s", output)
    return 0
