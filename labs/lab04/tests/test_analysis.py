"""Тести extract_record і build_report (варіант 10: score >= 6.0, PR=LOW)."""

import copy
import math

import pytest

from labs.lab04 import analysis


def cvss(payload):
    return payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]


def cve(payload):
    return payload["vulnerabilities"][0]["cve"]


def report(payload, cve_id, variant=10):
    record = analysis.extract_record(payload, cve_id)
    return analysis.build_report(record, cve_id, variant)


def set_rule_input(payload, score, privileges):
    data = cvss(payload)["cvssData"]
    data["baseScore"] = score
    data["privilegesRequired"] = privileges


@pytest.mark.parametrize(
    "score, privileges, expected",
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (6.1, "LOW", "review"),
        (9.8, "NONE", "other"),
        (9.8, "HIGH", "other"),
        (0.0, "LOW", "other"),
        (10, "LOW", "review"),
    ],
)
def test_variant10_rule(payload, cve_id, score, privileges, expected):
    set_rule_input(payload, score, privileges)
    result = report(payload, cve_id)
    assert result["decision"] == expected
    assert result["observed"] == privileges


@pytest.mark.parametrize(
    "variant, expected",
    [
        (1, "review"),
        (2, "review"),
        (3, "review"),
        (4, "review"),
        (5, "review"),
        (6, "review"),
        (7, "review"),
        (8, "other"),
        (9, "other"),
        (10, "other"),
        (11, "other"),
        (12, "other"),
        (13, "other"),
        (14, "other"),
        (15, "other"),
    ],
)
def test_sample_decision_for_every_variant(payload, cve_id, variant, expected):
    assert report(payload, cve_id, variant)["decision"] == expected


def test_full_report_for_sample(payload, cve_id):
    assert report(payload, cve_id) == {
        "cve_id": "CVE-2099-10001",
        "variant": 10,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
        "observed": "NONE",
        "decision": "other",
    }


def test_not_found(cve_id):
    result = analysis.build_report(
        analysis.extract_record({"vulnerabilities": []}, cve_id), cve_id, 10
    )
    assert result["decision"] == "not_found"
    assert result["cve_id"] == cve_id
    assert result["rule"]["threshold"] == 6.0
    assert result["score"] is None
    assert result["description"] is None
    assert result["vuln_status"] is None


def test_rejected_ignores_high_score(payload, cve_id):
    cve(payload)["vulnStatus"] = "Rejected"
    set_rule_input(payload, 9.9, "LOW")
    result = report(payload, cve_id)
    assert result["decision"] == "rejected"
    assert result["vuln_status"] == "Rejected"
    assert result["description"] == "Synthetic vulnerability for offline API testing."
    assert result["score"] is None
    assert result["observed"] is None


def test_missing_status_is_insufficient(payload, cve_id):
    del cve(payload)["vulnStatus"]
    result = report(payload, cve_id)
    assert result["decision"] == "insufficient_data"
    assert result["vuln_status"] is None
    assert result["score"] is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.pop("metrics"),
        lambda c: c["metrics"].pop("cvssMetricV31"),
        lambda c: c["metrics"].update(cvssMetricV31=[]),
    ],
)
def test_missing_score_is_insufficient(payload, cve_id, mutate):
    mutate(cve(payload))
    result = report(payload, cve_id)
    assert result["decision"] == "insufficient_data"
    assert result["score"] is None


def test_missing_variant_field_is_insufficient(payload, cve_id):
    del cvss(payload)["cvssData"]["privilegesRequired"]
    result = report(payload, cve_id)
    assert result["decision"] == "insufficient_data"
    assert result["score"] == 9.8
    assert result["observed"] is None


@pytest.mark.parametrize("bad", [None, "MEDIUM", "low", 1, ["LOW"], True])
def test_invalid_variant_field_raises(payload, cve_id, bad):
    cvss(payload)["cvssData"]["privilegesRequired"] = bad
    with pytest.raises(ValueError):
        report(payload, cve_id)


@pytest.mark.parametrize(
    "bad", ["9.8", True, False, None, math.nan, math.inf, -0.1, 10.1, [9.8]]
)
def test_invalid_base_score_raises(payload, cve_id, bad):
    cvss(payload)["cvssData"]["baseScore"] = bad
    with pytest.raises(ValueError):
        analysis.extract_record(payload, cve_id)


def test_missing_base_score_raises(payload, cve_id):
    del cvss(payload)["cvssData"]["baseScore"]
    with pytest.raises(ValueError):
        analysis.extract_record(payload, cve_id)


def add_secondary_first(payload, secondary_score=3.0, primary=True):
    items = cve(payload)["metrics"]["cvssMetricV31"]
    secondary = copy.deepcopy(items[0])
    secondary["type"] = "Secondary"
    secondary["source"] = "other@example.org"
    secondary["cvssData"]["baseScore"] = secondary_score
    secondary["cvssData"]["privilegesRequired"] = "LOW"
    if not primary:
        items[0]["type"] = "Secondary"
    items.insert(0, secondary)


def test_primary_has_priority_over_earlier_secondary(payload, cve_id):
    add_secondary_first(payload)
    result = report(payload, cve_id)
    assert result["score"] == 9.8
    assert result["score_source"] == "nvd@nist.gov"
    assert result["observed"] == "NONE"


def test_first_metric_selected_without_primary(payload, cve_id):
    add_secondary_first(payload, secondary_score=6.5, primary=False)
    result = report(payload, cve_id)
    assert result["score"] == 6.5
    assert result["score_source"] == "other@example.org"
    assert result["decision"] == "review"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.update(metrics=None),
        lambda c: c.update(metrics=[]),
        lambda c: c["metrics"].update(cvssMetricV31=None),
        lambda c: c["metrics"].update(cvssMetricV31={}),
        lambda c: c["metrics"].update(cvssMetricV31=["x"]),
        lambda c: c["metrics"]["cvssMetricV31"][0].update(cvssData=None),
        lambda c: c["metrics"]["cvssMetricV31"][0].pop("cvssData"),
        lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].update(version="3.0"),
        lambda c: c["metrics"]["cvssMetricV31"][0]["cvssData"].update(vectorString=""),
        lambda c: c["metrics"]["cvssMetricV31"][0].update(source=5),
        lambda c: c.update(vulnStatus=""),
        lambda c: c.update(vulnStatus=3),
        lambda c: c.update(descriptions="text"),
        lambda c: c.update(descriptions=[{"lang": "en", "value": 1}]),
        lambda c: c.update(descriptions=["en"]),
    ],
)
def test_malformed_structure_raises(payload, cve_id, mutate):
    mutate(cve(payload))
    with pytest.raises(ValueError):
        analysis.extract_record(payload, cve_id)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "text",
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": {}},
        {"vulnerabilities": [1]},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": []}]},
    ],
)
def test_malformed_wrapper_raises(bad, cve_id):
    with pytest.raises(ValueError):
        analysis.extract_record(bad, cve_id)


def test_id_mismatch_raises(payload):
    with pytest.raises(ValueError):
        analysis.extract_record(payload, "CVE-2099-99999")


def test_two_vulnerabilities_raise(payload, cve_id):
    payload["vulnerabilities"].append(copy.deepcopy(payload["vulnerabilities"][0]))
    with pytest.raises(ValueError):
        analysis.extract_record(payload, cve_id)


def test_description_is_first_non_empty_english(payload, cve_id):
    cve(payload)["descriptions"] = [
        {"lang": "es", "value": "hola"},
        {"lang": "en", "value": "  "},
        {"lang": "en", "value": "First English"},
        {"lang": "en", "value": "Second English"},
    ]
    assert report(payload, cve_id)["description"] == "First English"


def test_no_english_description_gives_none(payload, cve_id):
    cve(payload)["descriptions"] = [{"lang": "es", "value": "hola"}]
    assert report(payload, cve_id)["description"] is None


def test_payload_is_not_modified(payload, cve_id):
    before = copy.deepcopy(payload)
    report(payload, cve_id)
    assert payload == before


@pytest.mark.parametrize("variant", [0, 16, -1, True, "10", 10.0, None])
def test_invalid_variant_raises(payload, cve_id, variant):
    record = analysis.extract_record(payload, cve_id)
    with pytest.raises(ValueError):
        analysis.build_report(record, cve_id, variant)
