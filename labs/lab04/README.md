# Лабораторна робота №4 - NVD API та автоматизоване тестування

**Варіант 10:** низькі потрібні попередні привілеї.
Правило: `score >= 6.0` і `cvssData.privilegesRequired == "LOW"` у тій самій вибраній оцінці CVSS v3.1.

## Встановлення (з кореня репозиторію, Python 3.12+, активоване середовище)
```bash
pip install -r requirements.txt
```
Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER`, ціле від 1 до 15).

## Запуск
Локальний режим (без мережі, синтетичний запис CVE-2099-10001):
```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```
Запит до NVD (поодинокий, лише для ручної перевірки):
```bash
python -m labs.lab04.main --cve CVE-2021-44228
```
Необов'язковий ключ NVD передається змінною середовища `NVD_API_KEY` і надсилається лише в заголовку `apiKey`.

## Формат звіту (stdout, один JSON-об'єкт)
`cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`,
`vector`, `rule` (`threshold`, `field`, `expected`), `observed`, `decision`.
Стани `decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Коди завершення
`0` - звіт сформовано; `1` - помилка отримання, читання чи перевірки даних (повідомлення в stderr);
`2` - неправильні аргументи або номер варіанта.

## Перевірки
```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
Тести не звертаються до мережі: справжні запити Requests заборонені фікстурою в `tests/conftest.py`.
