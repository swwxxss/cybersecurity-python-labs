"""Тести командного інтерфейсу main()."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main
from labs.lab04.tests.conftest import SAMPLE_PATH

CVE = "CVE-2099-10001"


def forbid_network(monkeypatch):
    fake = Mock(side_effect=AssertionError("мережевий запит заборонено"))
    monkeypatch.setattr(main.api_client, "fetch_response", fake)
    return fake


def test_local_run_prints_single_json_report(monkeypatch, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)
    fake = forbid_network(monkeypatch)
    code = main.main(["--cve", CVE, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["decision"] == "review"
    assert report["variant"] == 1
    assert report["observed"] == "NETWORK"
    fake.assert_not_called()


def test_local_run_for_variant_10(capsys):
    code = main.main(["--cve", CVE, "--input", str(SAMPLE_PATH)])
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["variant"] == 10
    assert report["rule"] == {
        "threshold": 6.0,
        "field": "privilegesRequired",
        "expected": "LOW",
    }
    assert report["decision"] == "other"


def test_not_found_and_non_ascii_output(tmp_path, capsys):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_ensure_ascii_false(tmp_path, payload, capsys):
    payload["vulnerabilities"][0]["cve"]["descriptions"][0]["value"] = "Опис"
    path = tmp_path / "ua.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 0
    assert "Опис" in capsys.readouterr().out


def test_missing_file_gives_code_1(tmp_path, capsys):
    code = main.main(["--cve", CVE, "--input", str(tmp_path / "none.json")])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "файл" in captured.err
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("content", ["{not json", "", "[1, 2"])
def test_invalid_json_gives_code_1(tmp_path, capsys, content):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "JSON" in capsys.readouterr().err


def test_non_utf8_file_gives_code_1(tmp_path, capsys):
    path = tmp_path / "bin.json"
    path.write_bytes(b"\xff\xfe\x00")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert capsys.readouterr().err != ""


def test_invalid_structure_gives_code_1(tmp_path, capsys):
    path = tmp_path / "wrong.json"
    path.write_text('{"vulnerabilities": "x"}', encoding="utf-8")
    assert main.main(["--cve", CVE, "--input", str(path)]) == 1
    assert "перевірку" in capsys.readouterr().err


def test_id_mismatch_gives_code_1(tmp_path, payload, capsys):
    path = tmp_path / "s.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert main.main(["--cve", "CVE-2099-99999", "--input", str(path)]) == 1
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize(
    "value",
    [
        "cve-2021-44228",
        "CVE-21-44228",
        "CVE-2021-123",
        "CVE-2021-1234x",
        " CVE-2021-44228",
        "CVE-2021-44228\n",
        "",
        "abc",
    ],
)
def test_invalid_cve_is_argparse_error(capsys, value):
    with pytest.raises(SystemExit) as info:
        main.main(["--cve", value])
    assert info.value.code == 2
    assert capsys.readouterr().err != ""


def test_cve_is_required(capsys):
    with pytest.raises(SystemExit) as info:
        main.main([])
    assert info.value.code == 2


@pytest.mark.parametrize("variant", [0, 16, True, "10", 1.0, None, -3])
def test_invalid_variant_gives_code_2(monkeypatch, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "варіант" in captured.err


def test_remote_mode_uses_fetch(monkeypatch, payload, capsys):
    fake = Mock(return_value=payload)
    monkeypatch.setattr(main.api_client, "fetch_response", fake)
    assert main.main(["--cve", CVE]) == 0
    fake.assert_called_once_with(CVE)
    assert json.loads(capsys.readouterr().out)["cve_id"] == CVE


def http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("secret details", response=response)


@pytest.mark.parametrize(
    "error, fragment",
    [
        (requests.exceptions.ConnectTimeout("secret"), "час очікування"),
        (requests.exceptions.ReadTimeout("secret"), "час очікування"),
        (requests.exceptions.ConnectionError("secret"), "з'єднання"),
        (http_error(404), "404"),
        (http_error(503), "503"),
        (api_client.UnexpectedStatusError(302), "302"),
        (requests.exceptions.JSONDecodeError("secret", "{", 1), "JSON"),
        (requests.exceptions.RequestException("secret"), "запит"),
    ],
)
def test_network_errors_give_code_1(monkeypatch, capsys, error, fragment):
    monkeypatch.setenv("NVD_API_KEY", "fake-key-123")
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=error))
    assert main.main(["--cve", CVE]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert fragment in captured.err
    assert "secret" not in captured.err
    assert "fake-key-123" not in captured.err
    assert "Traceback" not in captured.err


def test_http_404_is_error_not_not_found(monkeypatch, capsys):
    monkeypatch.setattr(
        main.api_client, "fetch_response", Mock(side_effect=http_error(404))
    )
    assert main.main(["--cve", CVE]) == 1
    assert "not_found" not in capsys.readouterr().out
