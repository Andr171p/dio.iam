# DIOS IAM · документация

[Состояние репозитория](../README.md) · [Запуск](development/getting-started.md) · [Структура кода](development/layout.md)

Архитектурные документы описывают целевую систему. Реализованные сценарии перечислены в
[инструкции разработчика](development/getting-started.md). Статус «принято» у ADR означает выбор архитектуры.

## С чего начать

| Задача | Документ |
|---|---|
| Понять продукт, личный и корпоративный режимы | [Сценарии DIOS ID](product/scenarios.md) |
| Найти владельца данных | [Контексты и взаимодействия](architecture/overview.md) · [Организации и доступ](architecture/organizations.md) |
| Реализовать вход и переключение организации | [SSO, OIDC и OAuth](architecture/authentication.md) |
| Подключить бота или MCP | [Приложения и интеграции](architecture/apps.md) |
| Подключить Media, Notification или темы | [Интеграции](architecture/integrations.md) |
| Спланировать эксплуатацию | [Облако и on-premise](architecture/deployment.md) · [Переход с Desk](architecture/migration.md) |
| Выбрать место для нового кода | [Пакеты и стиль Python](development/layout.md) · [SDK и DDF](../sdk/python/README.md) |
| Понять причины выбора | [Архитектурные решения](architecture/adr/README.md) |

## История проектирования

[Первая схема владения данными](overview.md) и [первый черновик API](architecture/api-design.md)
сохранены для сравнения. В текущем проекте браузер работает через BFF, роли выделены в Access,
а `own` / `organization` обозначают область действия правила. Для OAuth используются отдельные scopes.

При изменении границы между контекстами обновляем карту, затронутый сценарий и проверки.
При пересмотре принятого решения добавляем ADR со ссылкой на предыдущий.
