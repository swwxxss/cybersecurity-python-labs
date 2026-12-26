# Лабораторна робота №2

**Тема:** Розробка консольних утиліт для задач кібербезпеки

**Варіант:** 10 — монітор термінів дії SSL/TLS-сертифікатів

**Група:** КБ-21з
**Виконала:** Паливода Оксана Максимівна

## Запуск

З кореня репозиторію в активованому `.venv`:

```cmd
pip install -r requirements.txt
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --certs-data labs/lab02/data/data_v10/ssl_certs.json --today 2026-12-16
python -m labs.lab02.main analyze --certs-data labs/lab02/data/data_v10/ssl_certs.json --today 2026-12-16 --days-warning 60 --format json --output-report out/report.json
ruff check .
ruff format --check .
```

## Файли даних

`data/data_v10/ssl_certs.json` містить 16 записів. П'ятнадцять записів
коректні, один неповний — він потрібен для перевірки обробки помилок.
Підтримуються поля `Domain`, `Issuer`, `ValidFrom`, `ValidTo`, `KeyLength`
і `SignatureAlgorithm`; регістр і підкреслення в назвах полів не важливі.

Звіт за замовчуванням зберігається поряд із JSON-файлом як
`ssl_expiry_report.csv`. Параметри `--format csv|json`,
`--output-report PATH` і `--days-warning N` змінюють формат, шлях і поріг
попередження. `--today YYYY-MM-DD` задає дату для відтворюваних перевірок;
без нього береться поточна дата UTC.

Якщо файл не знайдено, JSON пошкоджений або звіт неможливо записати,
утиліта виводить помилку й завершується з кодом 2. Некоректний окремий
запис пропускається з попередженням.
