"""Перевірка відповіді NVD і правило варіанта (без введення-виведення)."""

import math


class DataError(ValueError):
    """Відповідь не відповідає очікуваному контракту (підклас ValueError)."""


ALLOWED_VALUES = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

# variant: (поріг, поле cvssData, очікуване значення)
VARIANT_RULES = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

NOT_FOUND = "not_found"
REJECTED = "rejected"
INSUFFICIENT = "insufficient_data"
REVIEW = "review"
OTHER = "other"


def _non_empty_str(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DataError(f"Поле {name} має бути непорожнім рядком")
    return value


def _optional_str(container: dict, key: str, name: str) -> str | None:
    if key not in container:
        return None
    return _non_empty_str(container[key], name)


def _english_description(cve: dict) -> str | None:
    if "descriptions" not in cve:
        return None
    items = cve["descriptions"]
    if not isinstance(items, list):
        raise DataError("Поле descriptions має бути списком")
    chosen = None
    for item in items:
        if not isinstance(item, dict):
            raise DataError("Елемент descriptions має бути об'єктом")
        lang, text = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(text, str):
            raise DataError("lang і value у descriptions мають бути рядками")
        if chosen is None and lang == "en" and text.strip():
            chosen = text
    return chosen


def _select_metric(cve: dict) -> dict | None:
    """Вибрати оцінку CVSS v3.1: перша Primary, інакше перша в списку."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise DataError("Поле metrics має бути об'єктом")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    if not isinstance(items, list):
        raise DataError("Поле cvssMetricV31 має бути списком")
    if not items:
        return None
    if not all(isinstance(item, dict) for item in items):
        raise DataError("Елементи cvssMetricV31 мають бути об'єктами")
    for item in items:
        if item.get("type") == "Primary":
            return item
    return items[0]


def _valid_score(value: object) -> float:
    is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
    if not is_number or not math.isfinite(value) or not 0 <= value <= 10:
        raise DataError("baseScore має бути скінченним числом від 0 до 10")
    return float(value)


def _record(status, description, metric=None) -> dict:
    record = {
        "status": status,
        "description": description,
        "score": None,
        "score_source": None,
        "cvss_version": None,
        "vector": None,
        "cvss_data": None,
    }
    if metric is None:
        return record
    data = metric.get("cvssData")
    if not isinstance(data, dict):
        raise DataError("Поле cvssData має бути об'єктом")
    if "baseScore" not in data:
        raise DataError("У cvssData відсутнє поле baseScore")
    record["score"] = _valid_score(data["baseScore"])
    record["score_source"] = _optional_str(metric, "source", "source")
    record["vector"] = _optional_str(data, "vectorString", "vectorString")
    version = _optional_str(data, "version", "version")
    if version is not None and version != "3.1":
        raise DataError('Поле version має дорівнювати "3.1"')
    record["cvss_version"] = version
    record["cvss_data"] = dict(data)
    return record


def extract_record(payload: object, cve_id: str) -> dict | None:
    """Перевірити відповідь NVD і повернути внутрішній запис.

    Запис - словник із ключами: status, description (str або None),
    score (float або None), score_source, cvss_version, vector
    (str або None) і cvss_data (копія вибраного cvssData або None).
    Повертає None, якщо запису немає; ValueError - якщо структура хибна.
    Для статусу Rejected і відсутнього статусу оцінки не аналізуються.
    """
    if not isinstance(payload, dict):
        raise DataError("Відповідь має бути JSON-об'єктом")
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list) or len(vulns) > 1:
        raise DataError("vulnerabilities має бути списком із 0 або 1 елемента")
    if not vulns:
        return None
    item = vulns[0]
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        raise DataError("Елемент vulnerabilities має містити об'єкт cve")
    if cve.get("id") != cve_id:
        raise DataError("Ідентифікатор у відповіді не збігається із запитаним")
    status = _optional_str(cve, "vulnStatus", "vulnStatus")
    description = _english_description(cve)
    if status is None or status == "Rejected":
        return _record(status, description)
    return _record(status, description, _select_metric(cve))


def build_report(record: dict | None, cve_id: str, variant: int) -> dict:
    """Застосувати правило варіанта й повернути словник звіту."""
    valid = isinstance(variant, int) and not isinstance(variant, bool)
    if not valid or variant not in VARIANT_RULES:
        raise DataError("Номер варіанта має бути цілим числом від 1 до 15")
    threshold, field, expected = VARIANT_RULES[variant]
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": NOT_FOUND,
    }
    if record is None:
        return report
    report["description"] = record["description"]
    report["vuln_status"] = record["status"]
    if record["status"] == "Rejected":
        report["decision"] = REJECTED
        return report
    report["decision"] = INSUFFICIENT
    if record["status"] is None or record["score"] is None:
        return report
    report["cvss_version"] = record["cvss_version"]
    report["score"] = record["score"]
    report["score_source"] = record["score_source"]
    report["vector"] = record["vector"]
    data = record["cvss_data"]
    if field not in data:
        return report
    observed = data[field]
    if not isinstance(observed, str) or observed not in ALLOWED_VALUES[field]:
        raise DataError(f"Недопустиме значення поля {field}")
    report["observed"] = observed
    matches = record["score"] >= threshold and observed == expected
    report["decision"] = REVIEW if matches else OTHER
    return report
