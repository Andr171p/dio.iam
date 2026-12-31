# DIOS IAM

Единый вход в продукты DIOS, личные аккаунты, организации и приложения разработчиков.

**Стадия разработки** — архитектура и первый каркас. В HTTP-приложении доступен только
`GET /health/live`. Код входа, федерации и выдачи токенов пока черновой. Сервис нельзя
использовать для защиты приложений.

- [Карта документации](docs/README.md)
- [Границы контекстов](docs/architecture/README.md)
- [IAM · от входа до выдачи доступа](docs/architecture/iam/flow.md)
- [Структура и правила разработки](docs/development/layout.md)
- [Локальный запуск и тесты](docs/development/getting-started.md)
- [План перехода с Desk](docs/architecture/platform/migration.md)

| Путь | Назначение |
|---|---|
| [iam.back](iam.back/) | Один Python-проект. Точка сборки HTTP-приложения в `src/main.py` |
| [iam.web](iam.web/README.md) | План интерфейсов входа, аккаунта, организации и разработчика |
| [sdk/python](sdk/python/README.md) | Отдельный Python SDK для продуктов DIOS на DDF |
| [docs](docs/README.md) | Сценарии, архитектура, решения и инструкции |

Быстрый старт из корня репозитория с Python 3.14 и uv

```sh
cd iam.back
uv sync --locked
uv run --locked python -m unittest discover -s tests -v
uv run --locked uvicorn src.main:create_app --factory --reload
```

Проверка процесса — [http://127.0.0.1:8000/health/live](http://127.0.0.1:8000/health/live).
База, Redis, брокер и ключи подписи для этого запуска не нужны.
