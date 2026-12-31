# DIOS IAM · документация

[Состояние репозитория](../README.md) · [Запуск](development/getting-started.md) · [Структура кода](development/layout.md)

Архитектурные документы описывают целевую систему. Реализованные сценарии перечислены в
[инструкции разработчика](development/getting-started.md). Статус «принято» у ADR означает выбор архитектуры.

## С чего начать

| Задача | Документ |
|---|---|
| Понять продукт, личный и корпоративный режимы | [Сценарии DIOS ID](product/scenarios.md) |
| Найти владельца данных | [Карта шести контекстов](architecture/README.md) |
| Спроектировать вход | [IAM](architecture/iam/README.md) · [От попытки входа до grant](architecture/iam/flow.md) · [API](architecture/iam/api.md) |
| Разобрать доступ сотрудника | [Organizations](architecture/organizations/README.md) · [Directory](architecture/directory/README.md) · [Access](architecture/access/README.md) |
| Подключить бота или MCP | [Apps](architecture/apps/README.md) |
| Подключить Media, Notification или темы | [Интеграции](architecture/platform/integrations.md) · [Branding](architecture/branding/README.md) |
| Спланировать эксплуатацию | [Облако и on-premise](architecture/platform/deployment.md) · [Переход с Desk](architecture/platform/migration.md) |
| Выбрать место для нового кода | [Пакеты и стиль Python](development/layout.md) · [SDK и DDF](../sdk/python/README.md) |
| Понять причины выбора | [Архитектурные решения](architecture/adr/README.md) |

## История проектирования

[Первая схема владения данными](archive/overview.md) и [первый черновик API](archive/api-design.md)
сохранены для сравнения. В текущем проекте браузер работает через BFF, роли выделены в Access,
а `own` / `organization` обозначают область действия правила. Для OAuth используются отдельные scopes.

## Куда добавлять документ

`architecture/<context>/` повторяет названия пакетов `iam.back/src/`. Начинаем с README
контекста. Отдельная страница нужна, когда сценарий можно читать и менять самостоятельно.
В `platform/` остаются сквозные вопросы поставки, миграции и интеграций. Общие правила
разработки живут в `development/`. Из соседнего контекста ссылаемся на владельца правила.

При изменении границы между контекстами обновляем карту, затронутый сценарий и проверки.
При пересмотре принятого решения добавляем ADR со ссылкой на предыдущий.
