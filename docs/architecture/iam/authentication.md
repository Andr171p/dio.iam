# Попытка входа, подтверждения и SSO

[IAM](README.md) · [Сквозной сценарий](flow.md) · [Учётные данные](identity.md)

Пароль, passkey и внешний IdP приводят к одному результату — сервер получает проверенный
факт `Authentication`. Он не выдаёт токены напрямую. Отдельная функция проверяет,
достаточно ли фактов для создания сессии или продолжения выбранного сценария.

## Незавершённый вход

```python
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID


class LoginIntent(StrEnum):
    SIGN_IN = "sign_in"
    REAUTHENTICATE = "reauthenticate"
    LINK = "link"


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginAttempt:
    id: UUID
    intent: LoginIntent
    browser_binding: bytes
    created_at: datetime
    expires_at: datetime
    authorization_id: UUID | None = None
    organization_id: UUID | None = None
    user_id: UUID | None = None
    session_id: UUID | None = None


class AuthMethod(StrEnum):
    PASSWORD = "password"
    PASSKEY = "passkey"
    TOTP = "totp"
    FEDERATED = "federated"
    RECOVERY_CODE = "recovery_code"


@dataclass(frozen=True, slots=True, kw_only=True)
class Authentication:
    user_id: UUID
    method: AuthMethod
    authenticated_at: datetime
    connection_id: UUID | None = None
    organization_id: UUID | None = None
    user_verified: bool = False
    assurance: str | None = None
```

`browser_binding` — серверный отпечаток случайного секрета браузера. IP и User-Agent
не подходят для такой привязки. Для `link` и повторного входа требуются ожидаемые
`session_id` и `user_id`. `authorization_id` можно опустить при управлении аккаунтом.
`Challenge` хранит ссылку на попытку, метод, одноразовое состояние, срок и число попыток.
Цель проверки нельзя поменять после старта. Восстановление использует отдельную транзакцию.

```mermaid
stateDiagram-v2
    [*] --> Started
    Started --> Identified: email
    Started --> Verified: discoverable passkey или IdP
    Identified --> Verified: подтверждён способ
    Verified --> ChallengeRequired: нужен ещё фактор
    ChallengeRequired --> Verified: получено подтверждение
    Verified --> Completed: выполнена политика
    Started --> Expired
    Identified --> Expired
    ChallengeRequired --> Expired
    ChallengeRequired --> Failed: исчерпан лимит
    Completed --> [*]
    Expired --> [*]
    Failed --> [*]
```

Диаграмма показывает основные переходы. Для любого незавершённого состояния возможны отказ,
отмена и истечение срока. `Verified` означает успешную проверку одного способа.
Для `Completed` нужна итоговая проверка всех условий. Переход атомарный, с проверкой
текущей версии попытки. Параллельные ответы не добавляют один фактор дважды.

## Пароль и второй фактор

```mermaid
sequenceDiagram
    actor U as Пользователь
    participant W as DIOS ID Web
    participant A as Authentication
    participant C as Credentials
    participant S as Sessions
    U->>W: Ввести email и пароль
    W->>A: sign_in
    A->>C: verify_password
    C-->>A: Authentication
    A->>A: evaluate_login
    opt Требуется MFA
        A-->>W: challenge с доступными методами
        U->>W: TOTP или passkey
        W->>A: verify_challenge
        A->>C: Проверить и погасить challenge
        C-->>A: Ещё одно подтверждение
        A->>A: Повторно оценить политику
    end
    A->>S: create_session после разрешения
    S-->>W: Cookie на хосте IAM
    W-->>U: Продолжить исходный сценарий
```

Пароль и passkey доступны для первичного и повторного входа. У passkey учитываем
проверенные свойства WebAuthn. TOTP используем как второй фактор. Резервный код ограничен
восстановлением или специально разрешённым запасным сценарием. Социальный вход сам по
себе не доказывает MFA. Email OTP можно рассмотреть для ограниченных операций подтверждения
адреса. Его нельзя считать устойчивым к фишингу фактором.

## Объединение требований

Организация хранит свои требования в Organizations. IAM загружает их через публичный контракт
и переводит в локальную модель. Пример начального набора полей

```python
@dataclass(frozen=True, slots=True, kw_only=True)
class LoginPolicy:
    allow_password: bool = True
    allow_passkey: bool = True
    allow_social_login: bool = True
    require_mfa: bool = False
    required_connection_id: UUID | None = None
    max_auth_age: timedelta | None = None


company_policy = LoginPolicy(
    allow_password=False,
    allow_social_login=False,
    require_mfa=True,
    required_connection_id=UUID(int=42),
    max_auth_age=timedelta(hours=12),
)
```

Здесь компания требует конкретный корпоративный вход. Простой passkey DIOS сам по себе
не удовлетворяет этому требованию. Он может выступить дополнительным подтверждением,
если разрешён политикой. Для другой компании достаточно разрешённых локальных способов
с MFA. Ограничения компании проверяем только для её контекста.

| Входные правила | Как получить итог |
|---|---|
| Установка, пользователь, организация, приложение, операция | Все обязательные ограничения действуют одновременно |
| Разрешённые методы и подключения | Пересечение разрешённых вариантов в рамках каждого этапа |
| Требование MFA | Достаточно одного обязательного требования. Проверяем независимость факторов и свойства входа |
| Допустимый возраст | Самый короткий применимый срок, отсчитанный от реального подтверждения |
| Обязательное подключение | Проверяем точный ID, область, доверие к заявленному уровню и свежесть |
| Несовместимые требования | Отказ с безопасным объяснением. Администратор видит конфликт до включения правила |

При активации политики проверяем доступность путей для владельцев, тестовый вход
и механизм возврата. Запрет социальных входов для А не удаляет личные привязки.
Ни один запрошенный клиентом параметр не ослабляет базовые ограничения.

### Чистое решение

`evaluate_login(policy, authentications, now=...)` получает проверенные данные из application.
Сначала отбирает подтверждения нужного пользователя и допустимой сессии или текущей попытки.
Убирает просроченные, отозванные, чужие и неприменимые к действию подтверждения.
Затем проверяет метод, подключение, свойства факторов и свежесть.

| Решение | Действие приложения |
|---|---|
| `Allowed` | Завершить попытку или перейти к следующему шагу OAuth |
| `LoginRequired(connection_id)` | Запустить конкретный вход, например корпоративный OIDC |
| `ChallengeRequired(methods)` | Предложить только допустимые дополнительные проверки |
| `Denied(reason)` | Прекратить операцию, сохранить внутреннюю причину в аудите |

Функция не обращается к БД, Redis или HTTP. Нельзя получить MFA, просто предъявив дважды
один пароль. Внешние `acr` и `amr` учитываем только по проверенному договору доверия
подключения. Отсутствующую дату первичного входа у провайдера нельзя подменять временем
получения токена при проверке свежести.

## Сессия и устройства

```python
from ddf.domain.models import AggregateRoot


@dataclass(kw_only=True)
class Session(AggregateRoot):
    user_id: UUID
    secret_digest: bytes
    authenticated_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    idle_expires_at: datetime
    revoked_at: datetime | None = None

    def active(self, now: datetime) -> bool:
        return (
            self.revoked_at is None
            and now < self.expires_at
            and now < self.idle_expires_at
        )

    def revoke(self, now: datetime) -> None:
        if self.revoked_at is None:
            self.revoked_at = now
```

На примере входа в 09:00 с паролем, TOTP в 09:01, корпоративного OIDC А в 10:15 и
passkey в 11:40 сохраняем четыре отдельных факта. Время внешнего входа в А не обновляет
свежесть входа Б. `last_seen_at` отражает активность. Активность может сдвинуть
`idle_expires_at` в пределах абсолютного срока. Она не меняет `auth_time`.
При проверке `max_age` используем время применимого события согласно
[OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).

Секрет SSO передаём только браузеру в host-only cookie `__Host-dios-session` с
`Secure`, `HttpOnly`, `Path=/` и подходящим SameSite. Базовый вариант для навигации GET —
`Lax`. При повышении привилегий меняем секрет с защитой от фиксации сессии.
В аккаунте показываем имя устройства, браузер, ОС, последнюю активность и при необходимости
последний IP с ограниченным сроком хранения. Пользователь может завершить отдельную сессию.

## Повторное подтверждение для одной операции

Смена основной почты, привязка провайдера, выдача долгоживущего ключа, передача организации
и удаление аккаунта могут требовать свежего входа. API может вернуть запрос усиления
по [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470.html). BFF начинает новую авторизацию
с подходящими `acr_values` и `max_age`. Для передачи владения дополнительно связываем
одноразовое подтверждение с инициатором, организацией, новым владельцем и сроком.
Перед исполнением повторно проверяем права. Подмена получателя требует нового подтверждения.
