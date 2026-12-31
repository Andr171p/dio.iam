# Реализация IAM BC

[IAM](README.md) · [Общие правила репозитория](../../development/layout.md) · [Запуск каркаса](../../development/getting-started.md)

Это целевая раскладка одного пакета `iam.back/src/iam` внутри модульного монолита.
Создаём модуль, когда появляется сценарий и его тесты. Каталоги ниже показывают,
где искать ответственность, даже если исходный черновик пока находится в другом месте.

## Размещение по слоям

```text
src/iam/
  domain/
    identity/        models.py, types.py, vo.py, events.py, exceptions.py
    credentials/     models.py, types.py, vo.py
    authentication/  models.py, policies.py, types.py
    federation/      models.py, types.py
    sessions/        models.py, events.py, vo.py
    oauth/           models.py, types.py, vo.py, policies.py, exceptions.py
  application/
    identity/        registration.py, profile.py, emails.py, recovery.py
    authentication/  login.py, challenges.py, passwords.py, passkeys.py, totp.py
    federation/      flows.py, linking.py, providers.py, connections.py
    sessions/        commands.py, queries.py, repositories.py
    oauth/           authorization.py, consent.py, codes.py, clients.py, tokens.py, revocation.py
      grants/        authorization_code.py, refresh_token.py, client_credentials.py
    oidc/            discovery.py, userinfo.py, claims.py, logout.py
    security/        audit.py, signing.py, secrets.py
  infra/
    database/        models/, repositories/, mappers/
    federation/      vk/, yandex/, oidc/
    security/        argon2.py, jwt.py, webauthn.py, totp.py, keys.py
    redis/           challenges.py, flows.py
  api/
    dependencies/    auth.py, sessions.py, oauth.py
    routers/
      auth/          login.py, registration.py, federation.py, recovery.py, passkeys.py
      oauth/         authorize.py, token.py, revoke.py
      oidc/          discovery.py, userinfo.py, logout.py
      account/       profile.py, security.py, sessions.py, identities.py
  public.py
```

`repositories.py` и `dtos.py` добавляем рядом со сценарием по необходимости.
OIDC расширяет OAuth сведениями о входе. У него нет собственной копии пользователя и сессии.
`security` объединяет порты и инфраструктуру защиты. Правила допустимости входа остаются
чистыми функциями в домене. Настройки, клиенты и ключи подключаются при сборке процесса.
Импорт доменных моделей и DTO не должен требовать сети или переменных окружения.

## Сценарии и границы

| Функции | Ответственность |
|---|---|
| `register_user`, `link_identity` | Создание пользователя со способом входа, контроль уникальности привязки |
| `sign_in`, `verify_password`, `verify_challenge` | Ограничения попыток, проверка фактора и получение факта входа |
| `start_federation`, `complete_federation` | Состояние перехода, внешний обмен, проверка ответа |
| `evaluate_login`, `next_step` | Детерминированное решение по проверенным фактам |
| `create_session`, `revoke_session` | Сеанс, подтверждения, отзыв связанных grants и события |
| `continue_authorization`, `exchange_code` | Возобновление исходного запроса и обмен его кода |
| `refresh_tokens`, `issue_client_token`, `revoke_grant` | Ротация, машинный доступ и прекращение делегирования |

Функции получают зависимости явно. Классы нужны для объектов с состоянием, моделей,
репозиториев и адаптеров. Время передаём аргументом. В HTTP ожидаем типизированные
`CurrentUser`, `CurrentService` и `CurrentBot`. Обработчик определяет допустимый вид
вызывающего, извлекает установленный сервером ID и не принимает его из тела команды.

Фрагмент команды прекращения своего сеанса. `uow` уже открыт вызывающей стороной,
оба репозитория используют одну транзакцию. В целевой модели первый `session.revoke`
также регистрирует доменное событие, которое UoW сохраняет через outbox.

```python
async def revoke_session(session_id, *, user_id, sessions, grants, uow, now):
    session = await sessions.read(session_id, for_update=True)
    if session is None or session.user_id != user_id:
        raise SessionNotFoundError()
    if session.revoked_at is not None:
        return

    session.revoke(now)
    await sessions.update(session)
    await grants.revoke_for_session(session.id, now=now)
    await uow.commit()
```

Выдача и отзыв используют согласованный порядок блокировок и повторную проверку состояния,
чтобы после отзыва не появился новый активный grant. Публичные события не заменяют
транзакцию отзыва у владельца. Они распространяют результат в продукты.

## Что реализует DIOS и что делегируем

| Область | DIOS | Библиотека или инфраструктура |
|---|---|---|
| OAuth и OIDC | Собственный issuer, профиль клиентов, UI, consent, SSO, организация и жизненный цикл grant | Разбор и проверки стандартных сообщений, PKCE и протокольные примитивы |
| Внешний OIDC | Доверенные подключения, область и политика привязки | Discovery, проверка ID token и JOSE в рамках явной конфигурации |
| JWT и JWKS | Состав claims, допустимый профиль, аудитория, публикация и ротация ключей | Подпись и верификация проверенной реализацией, защищённое хранилище закрытых ключей |
| WebAuthn | Регистрация устройств, срок challenge, RP ID, разрешённые origins и требование user verification | Проверка регистрационного ответа, assertion, форматов и подписи |
| Пароли, TOTP, резервные коды | Политика, лимиты, атомарное погашение и аудит | Argon2id, TOTP, криптографический генератор, шифрование секретов |
| DDF | Агрегаты и события DIOS, адаптеры к контекстам | Entity, AggregateRoot, UoW, репозитории, кеш, outbox, лимиты и наблюдаемость в доступной версии |
| SDK продукта | Проверка профиля DIOS и подготовка данных вызывающего для API | Переиспользуем транспорт и кеш DDF после проверки совместимости |

Выбор конкретных протокольных библиотек пока открыт. До фиксации в ADR проверяем Python 3.14,
async-интеграцию, поддержку нужных расширений, тесты совместимости, обновления безопасности
и лицензию. Экспериментальный verifier Keycloak из DDF не задаёт профиль токена DIOS.
Для первого среза нужен стандартный OIDC-клиент, независимый от SDK DIOS.

## Хранение и конкурентные операции

| PostgreSQL, схема `iam` | Что защищаем |
|---|---|
| `users`, `email_addresses` | Стабильный ID, уникальность логина, одна основная подтверждённая почта при её наличии |
| `passwords`, `passkeys`, `totp_credentials`, `recovery_codes` | Уникальность credential ID, последний способ входа, одноразовое погашение |
| `connections`, `external_identities` | Владелец и версия подключения, уникальность пары подключения и subject |
| `sessions`, `session_authentications` | Отзыв, сроки и область подтверждения |
| `oauth_clients`, `oauth_client_secrets` | Профиль клиента, независимая ротация секретов |
| `oauth_consents`, `oauth_authorization_codes` | Объём согласия и единственность выпуска кода по запросу |
| `oauth_grants`, `oauth_refresh_tokens` | Неизменность контекста и сериализация ротации |
| `security_events`, outbox | Аудит и надёжная доставка без секретов |

Redis хранит краткоживущие записи `iam:login:{id}`, `iam:registration:{id}`,
`iam:federation:{state_digest}`, `iam:challenge:{id}`, `iam:authorization:{id}`
и счётчики `iam:ratelimit:…`. Для записи фиксируем срок, привязку и состояние погашения.
При недоступности временного хранилища незавершённый вход прерывается.
Одноразовый доступ не строим на паре отдельных операций чтения и удаления.
TTL кеша сам по себе не гарантирует выполнение бизнес-инварианта.

## Что проверить до подключения Messenger

| Уровень | Обязательные примеры |
|---|---|
| Домен | Границы срока, два одинаковых фактора, чужое подтверждение, несовместимые политики, отсутствие email |
| Application | Порядок шагов, `prompt=none`, отказ от согласия, повторная привязка, приглашение до и после создания членства |
| Хранилище | Двойная отвязка, два callback, два обмена кода, параллельный refresh и отзыв, сбой между commit и HTTP-ответом |
| Провайдеры | Разные issuer и nonce, отсутствующий email, отозванное подключение, правильное разделение двух транзакций OAuth |
| HTTP и BFF | Три вкладки, смена контекста, выход с одного устройства, отказ в доступе после исключения и повторного вступления |
| Эксплуатация | Недоступность Redis и IdP, ротация ключей, задержка outbox, повторная доставка, работа on-premise без внешней сети |

Проверяем отсутствие кодов, токенов, секретов и полных профилей в логах, метриках и событиях.
См. [условия запуска OAuth](oauth.md) и [деградацию платформы](../platform/deployment.md).
