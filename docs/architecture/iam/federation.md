# Федерация и привязка аккаунтов

[IAM](README.md) · [Решение о провайдерах](../adr/0006-federation.md) · [Попытка входа](authentication.md)

Добавление второго Keycloak для новой компании — операция в консоли. Добавление
нового нестандартного социального провайдера — изменение кода DIOS. Эта граница
позволяет подключать компании без перезапуска и сохранять проверяемую семантику полей.

## Три уровня конфигурации

| Понятие | Что определяет | Кто меняет |
|---|---|---|
| `Provider` | Реализацию протокола и перевод проверенного ответа в типы DIOS | Разработчик адаптера |
| `Connection` | Конкретного издателя, клиента, ссылку на секрет, область доверия и статус | Оператор установки или уполномоченный администратор организации |
| `LoginPolicy` | Можно ли использовать подключение, обязательно ли оно и нужен ли ещё фактор | Установка и организация в рамках собственных полномочий |

Глобальные VK ID и Яндекс ID включаются конфигурацией установки. Для каждого сохраняется
стабильный ID подключения. Перезапуск и ротация секрета его не меняют. Пример имён настроек

```dotenv
VK_ENABLED=true
VK_CLIENT_ID=...
VK_CLIENT_SECRET=...
YANDEX_ENABLED=true
YANDEX_CLIENT_ID=...
YANDEX_CLIENT_SECRET=...
```

Значения секретов поставляются защищённо. В репозитории и пользовательском UI их нет.
Установка может отключить внешние сети, социальные входы или настройку корпоративного OIDC.
Организация не может включить отключённую оператором возможность.

## Контракт адаптера

```python
from typing import Protocol

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class Authorization:
    redirect_uri: str
    state: str
    code_challenge: str
    nonce: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class Callback:
    params: Mapping[str, str] = field(repr=False)
    redirect_uri: str
    code_verifier: str = field(repr=False)
    expected_nonce: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalUser:
    subject: str
    email: str | None = None
    email_verified: bool = False
    display_name: str | None = None
    avatar_url: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ExternalAuthentication:
    user: ExternalUser
    authenticated_at: datetime | None = None
    methods: frozenset[str] = frozenset()
    assurance: str | None = None


class Provider(Protocol):
    def authorize(self, request: Authorization) -> str: ...

    async def authenticate(self, callback: Callback) -> ExternalAuthentication: ...
```

Адаптер знает URL, параметры и формат своего провайдера. Метод `authorize` использует
уже проверенную конфигурацию. При необходимости сетевой discovery выполняется до него.
После обмена кода и проверок Яндекс-адаптер может нормализовать профиль так

```python
def yandex_user(profile) -> ExternalUser:
    return ExternalUser(
        subject=profile.id,
        email=profile.default_email,
        display_name=profile.display_name,
    )
```

Наличие адреса не выставляет `email_verified=True`. Используем явное подтверждение,
которое признаёт договор доверия. У Яндекса фиксируем выбор стабильного `id` в контракте
адаптера. `psuid` зависит от пары клиента и пользователя. Для VK учитываем его параметры
обмена, включая `device_id`. Выбор атрибутов проверяем на тестовых ответах каждого провайдера.
См. [Яндекс ID](https://yandex.ru/dev/id/doc/ru/user-information) и [VK ID SDK](https://github.com/VKCOM/vkid-web-sdk).

Сборка глобальных адаптеров в bootstrap, фрагмент с зависимостями проекта

```python
def build_providers(settings, http) -> dict[str, Provider]:
    providers: dict[str, Provider] = {}
    if settings.vk.enabled:
        providers["vk"] = Vk(settings.vk, http)
    if settings.yandex.enabled:
        providers["yandex"] = Yandex(settings.yandex, http)
    return providers
```

Для нового провайдера нужны адаптер, настройки, явное подключение в bootstrap, контрактные
тесты и кнопка в UI. Маппинг профиля пишем в Python и ревьюим. Нестандартные роли,
выражения из настроек и удалённые плагины не исполняются. Корпоративный адаптер `Oidc`
создаётся по проверенной версии подключения. В кеше учитываем ID и версию конфигурации.

## Модель подключения

```python
from uuid import UUID

from ddf.domain.models import AggregateRoot


@dataclass(kw_only=True)
class Connection(AggregateRoot):
    provider: str
    name: str
    client_id: str
    secret_ref: str
    organization_id: UUID | None = None
    issuer: str | None = None
    enabled: bool = False


@dataclass(kw_only=True)
class ExternalIdentity(AggregateRoot):
    user_id: UUID
    connection_id: UUID
    subject: str
    linked_at: datetime
    last_used_at: datetime | None = None
```

Это форма записи. При создании проверяем допустимость сочетания полей. Например,
для корпоративного OIDC обязательны `organization_id` и `issuer`. Отсутствие организации
разрешено только явно зарегистрированному глобальному подключению. Удаление организации
не превращает корпоративную запись в глобальную.

Внешняя связь уникальна по `(connection_id, subject)`. Для OIDC проверяем точное сочетание
издателя и `sub` внутри доверенного подключения. Перенос в другую организацию,
замена issuer или смена пространства внешних идентификаторов требует нового подключения
и явной миграции доверия. По одному email автоматического переноса нет.

## Подключить Keycloak компании А

1. Администратор с нужными правами и свежим подтверждением указывает название, issuer,
   client ID и секрет. IAM отдаёт точный callback для регистрации у IdP, например
   `https://id.dios.example/federation/{connection_id}/callback`. В БД хранится ссылка на секрет.
2. Проверяем HTTPS, доверие к сертификату, доступность issuer и разрешённые сетевые адреса
   для discovery, JWKS и endpoint-ов. Ограничиваем перенаправления, размер и время ответов.
   Внутренние адреса on-premise разрешает оператор явно. Сверяем issuer метаданных
   с ожидаемым по [OIDC Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html).
3. В режиме проверки выполняем тестовый вход без выдачи продуктового доступа.
   Показываем результат и доступность нужных подтверждений. Активацию обязательного SSO
   отделяем от сохранения настроек. Сохраняем проверенный путь возврата администратора.
4. Перед callback сверяем сохранённые попытку, браузер, намерение, одноразовый state
   и ожидаемое подключение. Защищаемся от смешения провайдеров через проверку `iss`
   ответа по [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) при поддержке
   и раздельные зарегистрированные callback URI по [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4).
   Выбор token endpoint берём из доверенной конфигурации.
5. Обмениваем внешний code с сохранённым verifier. Проверяем подпись ID token, алгоритм,
   issuer, audience, `azp` при необходимости, сроки и nonce. При получении UserInfo
   сверяем `sub`. Для OAuth без OIDC используем проверенный ответ API провайдера.
   Токены внешнего входа не передаются продуктам. Для простого входа не сохраняем их надолго.

## Личный вход, привязка и уровень доверия

```mermaid
flowchart TD
    Start["Проверенный ответ глобального провайдера"] --> Known{"Связь уже есть?"}
    Known -->|Да| Login["Проверить аккаунт и политику входа"]
    Known -->|Нет| Choice["Предложить регистрацию или вход в существующий DIOS ID"]
    Choice --> New["Создать User и ExternalIdentity вместе"]
    Choice --> Existing["Подтвердить существующий DIOS ID и намерение link"]
    Existing --> Link["Однократно записать свободную связь"]
    New --> Login
    Link --> Login
    Login --> Result["Следующий шаг входа или отказ"]
```

При первом входе не раскрываем, чей адрес найден и зарегистрирован ли он. Если пользователь
выбрал существующий аккаунт, запускаем отдельную подтверждённую привязку. Нельзя превратить
случайный callback входа в `link`. При необходимости повторяем внешний вход.

В Account пользователь выбирает «Подключить VK ID». Требуем свежую проверку владельца,
фиксируем `intent=link`, сессию и пользователя. После callback повторно проверяем их,
отказываем при чужой связи и обрабатываем гонку уникальным ограничением. После фиксации
уведомляем владельца. Отвязка требует свежего подтверждения и проверенного оставшегося
способа входа. Принципы связи аккаунтов описаны в [NIST SP 800-63C-4](https://pages.nist.gov/800-63-4/sp800-63c.html).

| Способ | Где действует по умолчанию |
|---|---|
| Личный пароль, passkey, привязанные глобальные VK и Яндекс | Владелец DIOS ID. Организация может потребовать отдельный способ |
| Корпоративный Keycloak А | Только А, при выполнении условий членства или ограниченной процедуры вступления |
| Корпоративный IdP Б | Только Б. Подтверждение А не учитывается |
| Доверенный IdP всей on-premise установки | Возможное расширение. Требует отдельного решения оператора |

Для личного аккаунта первый корпоративный вход связываем с подтверждённым владельцем DIOS ID
и одобренной процедурой вступления. В пилоте используем корпоративный вход как дополнительный
шаг уже установленной личной сессии. Корпоративный администратор не получает право
восстанавливать личный DIOS ID, читать личные чаты, выпускать grants Б или заменять
глобальные средства входа. Будущее управление жизненным циклом описано в [Identity](identity.md).
