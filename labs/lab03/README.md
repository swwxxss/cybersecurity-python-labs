# Лабораторна робота №3 — FastAPI + SQLite

**Варіант 10: облік навантаження серверних ресурсів.**
Категорії: `cpu`, `memory`, `disk`. `value` — використання ресурсу у відсотках
(`percent`, від 0 до 100 включно), `status` — `new` / `in_progress` / `done`.
Поріг навантаження — 80.0 percent.

## Встановлення (з кореня репозиторію, у віртуальному середовищі)
```bash
pip install -r requirements.txt
```

## Початкове заповнення (3 категорії, 8 записів; повторний запуск нічого не змінює)
```bash
python -m labs.lab03.seed
```

## Запуск API
```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```
Swagger UI: http://127.0.0.1:8000/docs, OpenAPI: http://127.0.0.1:8000/openapi.json

## Приклади запитів
```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"
curl -i -X POST "http://127.0.0.1:8000/records" -H "Content-Type: application/json" \
  -d '{"code":"V10-TEST","title":"Навчальне вимірювання","category_id":1,"value":85.5,"status":"new"}'
curl -i -X POST "http://127.0.0.1:8000/records/bulk" -H "Content-Type: application/json" \
  -d '[{"code":"V10-ROLLBACK","title":"Перший елемент","category_id":1,"value":40.0,"status":"new"},{"code":"V10-01","title":"Дублікат коду","category_id":2,"value":50.0,"status":"new"}]'
```
Остання команда повертає `409`; запис `V10-ROLLBACK` не зберігається.

## Структура
`main.py` (застосунок), `routers/` (маршрути), `repository.py` (SQL),
`schemas.py` (Pydantic), `database.py` + `schema.sql` (база), `seed.py` + `data/seed.json`
(початкові дані), `config.py` (параметри варіанта). Файл `data/lab3.sqlite3`
створюється програмою і не додається до Git.
