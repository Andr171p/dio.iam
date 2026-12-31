# Архив · первый проект API

Исторический черновик. Действующий проект описан в [HTTP-контракте IAM](../architecture/iam/api.md).

## Какие сценарии мы поддерживаем

| Сценарий | Endpoint | Кто использует | Результат |
|---|---|---|---|
| Authorization Code + PKCE | /oauth/authorize → /oauth/token | DIO Desk SPA, AI Chats SPA | Access + Refresh |
| Client Credentials | /oauth/token | Сервисный Client | Access |
| Refresh Token | /oauth/token | Приложение с действующим grant | Новые Access + Refresh |
| Email + Password Login | /auth/login | Браузер на странице IAM | SSO cookie |
| Organization Selection | /oauth/authorize с organization_id | Пользовательская SPA | Новая пара токенов с org_id и mid |

Последняя строка — расширение нашего authorization flow, а не отдельный стандартный OAuth grant type.

В результате password, VK и Yandex остаются способами получения AuthenticationSession, а OAuth работает с уже установленной личностью пользователя.


