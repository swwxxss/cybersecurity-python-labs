"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os

import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TIMEOUT = (3.05, 10)
API_KEY_ENV = "NVD_API_KEY"


class UnexpectedStatusError(Exception):
    """Сервер повернув успішний, але не очікуваний код (не 200)."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"Неочікуваний код відповіді: {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Заголовки запиту; apiKey додається лише за наявності ключа."""
    headers = {"Accept": "application/json"}
    api_key = (os.getenv(API_KEY_ENV) or "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> object:
    """Виконати один GET-запит і повернути декодований JSON."""
    response = requests.get(
        NVD_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
