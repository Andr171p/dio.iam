# OAuth и OpenID Connect

[IAM](README.md) · [Жизненный цикл запроса](flow.md) · [HTTP-контракт](api.md)

Продукт получает делегированный доступ через OAuth. OIDC позволяет приложению установить,
кто вошёл. SSO повторно использует подтверждения серверной сессии DIOS.
Ниже целевой профиль для реализации и контрактных тестов.

В [доменной реализации](../../../iam.back/src/iam/domain/oauth/logic.py) общий неизменяемый
снимок `Access` объединяет пользователя, клиента, ресурс, scopes и членство. Согласие,
код и grant используют его вместо повторения полей из примеров ниже. Первая версия
требует запись `Consent` для каждого пользовательского grant. Предварительное одобрение
и поля взаимодействия OIDC остаются частью целевого контракта.

Код приложения должен подтвердить клиента, проверить актуальность пользователя, членства
и политики, вычислить PKCE S256 и передать защищённые отпечатки секретов.
При `CodeAlreadyUsedError` нужно найти grant по `code_id` и отозвать его.
Результат `None` от `rotate_refresh_token` означает, что домен уже отозвал grant.
В обоих случаях сохраняем отзыв и события до ответа об ошибке. Проверки модели
не заменяют блокировок и уникальных ограничений в БД.

## Что хранит каждое звено

| Объект | Владелец и назначение |
|---|---|
| SSO session | IAM. Личность, способы, время входа, срок бездействия, абсолютный срок и отзыв |
| Сеанс продукта | BFF. Случайный идентификатор в cookie. Токены остаются на сервере |
| Запрос авторизации | IAM. Проверенные клиент, redirect URI, PKCE, ресурс, scopes, nonce и выбор организации |
| Authorization code | Короткоживущая одноразовая привязка к подтверждённому запросу |
| Grant | Клиент, пользователь, сессия, ресурс, контекст, согласованный доступ и состояние отзыва |
| ID token | Удостоверяет вход для клиента OIDC. API его отклоняет |
| Access token | Доступ к одному API в конкретном контексте |
| Refresh token | Продление конкретного grant. Целевой формат — непрозрачный секрет с ротацией |

## Модель делегирования

```mermaid
erDiagram
    CLIENT ||--o{ CLIENT_SECRET : rotates
    CLIENT ||--o{ AUTHORIZATION_REQUEST : initiates
    AUTHORIZATION_REQUEST ||--o| AUTHORIZATION_CODE : completes
    AUTHORIZATION_CODE ||--o| GRANT : creates
    CLIENT ||--o{ CONSENT : requests
    USER ||--o{ CONSENT : approves
    SESSION ||--o{ GRANT : authorizes
    CLIENT ||--o{ GRANT : receives
    GRANT ||--o{ REFRESH_TOKEN : rotates
```

Здесь показан пользовательский Code Flow. Временные объекты не требуют постоянных
внешних ключей. Для машинного доступа используется отдельный сценарий.

### Client и AuthorizationRequest

Один продукт может иметь несколько зарегистрированных клиентов. `messenger-web` —
конфиденциальный BFF. `messenger-ios` и `messenger-android` — публичные клиенты.
`messenger-backend` и `kb-indexer` — отдельные сервисные клиенты. Разрешённые способы
аутентификации, grants, ресурсы, redirect URI и scopes регистрируем явно.
У публичного клиента нет требования общего секрета. У конфиденциального допускаем
перекрывающиеся ключи для ротации с независимым отзывом.

```python
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from ddf.domain.models import AggregateRoot, Entity


class ClientKind(StrEnum):
    PUBLIC = "public"
    CONFIDENTIAL = "confidential"


@dataclass(kw_only=True)
class Client(AggregateRoot):
    client_id: str
    name: str
    kind: ClientKind
    auth_method: str
    redirect_uris: frozenset[str]
    grant_types: frozenset[str]
    allowed_scopes: frozenset[str]
    allowed_resources: frozenset[str]
    enabled: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationRequest:
    id: UUID
    client_id: str
    redirect_uri: str
    resource: str
    scopes: frozenset[str]
    code_challenge: str
    expires_at: datetime
    state: str | None = None
    nonce: str | None = None
    organization_id: UUID | None = None
    prompt: frozenset[str] = frozenset()
    max_age: int | None = None
    acr_values: tuple[str, ...] = ()
```

До построения объекта проверяем `response_type=code`, `code_challenge_method=S256`,
точное совпадение redirect URI и допустимые параметры клиента. Для OIDC DIOS ожидаем
`openid`, state и nonce. Исходная строка redirect URI сохраняется без нормализации.
Состояние прогресса, привязка браузера и выбор пользователя ведутся отдельно.
Клиенту разрешено запросить один целевой `resource`. Подробнее в
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html).

Второй продукт выполняет свой OIDC flow. Повторный ввод данных нужен только при отсутствии
подходящей SSO-сессии либо по требованиям приложения или организации. Cookie IAM ограничена
хостом IAM. BFF каждого продукта использует свою `Secure`, `HttpOnly`, host-only cookie,
политику SameSite под фактический callback, проверку Origin и защиту от CSRF.

При нескольких вкладках BFF ведёт в одной браузерной сессии отдельные grants. URL рабочего
пространства определяет запрошенный контекст. BFF находит его среди grants этой сессии
и проверяет совпадение. Подмена параметра не даёт прав. Переключение запускает новую
авторизацию через действующую SSO-сессию. Refresh сохраняет исходный контекст.

`organization_id` — расширение DIOS для запроса контекста. Сервер сам находит членство.
Внешние клиенты могут выбрать организацию в UI согласия. Стандартный параметр `resource`
определяет целевое API, `scope` задаёт запрошенные возможности. Смена приложения, организации
или увеличение прав требует новой авторизации. Не поддерживаем implicit и password grant.

### Consent и Grant

`Consent` запоминает решение пользователя. `Grant` представляет конкретно выданный доступ
для клиента в рамках сессии. Для доверенного первого приложения возможен явно
предварительно одобренный набор scopes. Для стороннего приложения показываем
разработчика, ресурс, контекст, действия и условия продления. Согласие пользователя
не подменяет [одобрение установки](../apps/README.md) администратором.

```python
@dataclass(frozen=True, slots=True)
class GrantMember:
    organization_id: UUID
    membership_id: UUID


@dataclass(kw_only=True)
class Consent(AggregateRoot):
    user_id: UUID
    client_id: str
    resource: str
    scopes: frozenset[str]
    member: GrantMember | None = None
    revoked_at: datetime | None = None


@dataclass(kw_only=True)
class Grant(AggregateRoot):
    user_id: UUID
    session_id: UUID
    client_id: str
    resource: str
    scopes: frozenset[str]
    member: GrantMember | None
    expires_at: datetime
    revoked_at: datetime | None = None

    def active(self, now: datetime) -> bool:
        return self.revoked_at is None and now < self.expires_at


@dataclass(kw_only=True)
class RefreshToken(Entity):
    grant_id: UUID
    secret_digest: bytes
    expires_at: datetime
    used_at: datetime | None = None
    revoked_at: datetime | None = None
```

`GrantMember` — локальное значение, которое application строит из проверенной ссылки
Organizations. Домен IAM не импортирует модели соседнего контекста. Поля `member=None`
соответствуют явно разрешённому личному режиму. В записи grant дополнительно фиксируем
основание делегирования (согласие или версию предварительного одобрения), время и уровень
подтверждений. `active()` проверяет только собственное состояние. Для выдачи и обновления
проверяем и связанные объекты.

## Границы транзакций

### Выдать код и обменять его

Предлагаем хранить коды в PostgreSQL вместе с grants, чтобы погашение кода и запись
доступа имели общую транзакцию. В Redis остаётся временный прогресс входа. На каждый
`authorization_id` можно выпустить только один код. Уникальность обеспечивает БД даже
при двух одновременных запросах. После фиксации закрываем прогресс. Ограничение уникальности
живёт не меньше срока исходного запроса. В хранилище оставляем отпечаток секрета.

Под блокировкой записи кода проверяем срок, отсутствие использования, клиента, redirect URI,
PKCE S256 и ранее подтверждённый контекст. Сверяем пользователя, сессию, активность
организации и членства, действующее согласие и актуальные требования. Для конфликтующих
изменений проверяем версию решения или сериализуем операции. Код, grant, первая запись
refresh при разрешённом продлении и события фиксируются согласованно. Ответ выдаётся
после успешной фиксации. Повторный обмен отклоняется. Если доступ уже выдан по этому
коду, отзываем связанный grant при подтверждённом повторном предъявлении согласно
[правилам обмена кода](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2).

### Продлить grant

1. Установить клиента и проверить его способ аутентификации. Найти refresh token
   по защищённому отпечатку. Неизвестный или чужой секрет не меняет чужую семью.
2. Заблокировать grant и перечитать текущее состояние токена. В первой версии
   один grant соответствует одной семье ротации.
3. При повторном использовании погашенного токена отозвать семью, записать аудит
   и outbox, зафиксировать транзакцию. Только после этого вернуть `invalid_grant`.
   Исключение до commit не должно откатывать отзыв.
4. Для действующего токена проверить сроки, блокировки, подтверждения, клиента,
   сессию, согласие, организацию и **исходный** `mid`. При необходимости нового
   интерактивного входа вернуть клиента к авторизации. Не расширять scopes.
5. Погасить старый токен и создать новый одним commit. При потере ответа клиент
   начинает новую авторизацию. Старые отпечатки сохраняются на срок обнаружения
   повторного использования. BFF объединяет одновременные обновления одного grant.

Непрозрачный refresh token подходит, потому что отзыв и ротация всё равно требуют
состояния у сервера. Для `client_credentials` токен обновляется новой аутентификацией
сервиса. Пользовательская SSO-сессия, consent и refresh token здесь не нужны.

## Форматы секретов и проверка API

| Значение | Формат и место хранения |
|---|---|
| SSO cookie | Случайный секрет. Отпечаток в PostgreSQL, кеш ограничен сроком |
| Authorization code | Непрозрачный одноразовый секрет. PostgreSQL |
| Access token | Подписанный JWT. Локальная проверка по JWKS, целиком не пишем в БД |
| ID token | JWT только для клиента OIDC. Клиент проверяет подпись, issuer, свою аудиторию, время и nonce |
| Refresh token | Непрозрачный случайный секрет, сервер хранит отпечаток и цепочку использования |
| Восстановление | Короткоживущее одноразовое состояние для одной операции |
| Ключ бота | Отзываемый секрет установки с ограниченной областью, без прав владельца |

Для JWT access token проверяем заголовок `typ=at+jwt`, допустимый алгоритм, доверенный
ключ, подпись, точное совпадение `iss`, `aud`, срок и обязательные claims по RFC 9068.
`sub` обозначает действующего субъекта, `client_id` — запросившее приложение. Субъекты
разных видов имеют непересекающиеся идентификаторы. Тип различает пользователя, сервис
и бота. Для сотрудника `org_id` и `mid` обязательны вместе. Для бота применяется
`installation_id`. Роли, дерево отделов и данные профиля запрашиваются отдельно.

Обязательны `exp`, `iat`, `jti`, `client_id` и `sub`. Проверяем `nbf` при наличии
и scopes, необходимые для конкретной операции. Начальные параметры для тестирования —
код на 60 секунд и access token на 5 минут. Секреты не включаем в события и логи.

Выход из приложения удаляет его серверную сессию и отзывает соответствующий grant.
Для выхода из DIOS отзываем SSO-сессию и связанные grants, уведомляем BFF через
[Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html).
Уже выданный JWT требует отдельного механизма [ограничения задержки отзыва](../platform/deployment.md).

## Условия подключения первого продукта

- Минимальный настраиваемый OIDC-клиент проходит discovery, код, повторный вход и logout.
- Проверены неверные issuer, audience, тип токена, redirect URI, PKCE, state и nonce,
  повторное использование кода и конкурентный refresh. Ошибки не раскрывают секреты.
- Проверены независимые вкладки, истёкшее членство, блокировка, принудительный MFA,
  восстановление аккаунта, привязка внешней личности и ротация ключей.
- До внешнего запуска нужны проверка совместимости [OpenID Foundation](https://openid.net/certification/),
  модель угроз, независимое ревью и сопоставление проверок с [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/).
  Прохождение тестов совместимости само по себе не подтверждает сертификацию.

Основа протокола — [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html),
[OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html),
[JWT Access Tokens](https://www.rfc-editor.org/rfc/rfc9068.html),
[Browser-Based Applications](https://www.rfc-editor.org/rfc/rfc10017.html)
и [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html).
