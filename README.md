# SecureMessaging

Навчальний проєкт захищеного обміну повідомленнями на основі ASP.NET Core Web API, React та Keycloak.

## Технології

- **ASP.NET Core (.NET 10)** — Web API.
- **React + TypeScript (Vite)** — браузерний клієнт.
- **Keycloak** — автентифікація OpenID Connect та OAuth 2.0.
- **Docker Compose** — запуск Keycloak.
- **RSA-OAEP-SHA256** — захищене передавання AES-ключа.
- **AES-256-CBC / PKCS7** — шифрування повідомлень.
- **HMAC-SHA256 та SHA-256** — перевірка цілісності повідомлень.

## Структура проєкту

- `SecureMessaging.Api` — Web API, контролери, перевірка JWT та керування сесіями.
- `SecureMessaging.Core` — спільні моделі й криптографічні сервіси.
- `SecureMessaging.Client` — консольний клієнт із підтримкою OAuth 2.0 Client Credentials.
- `SecureMessaging.Web` — React SPA з авторизацією через Keycloak та журналом HTTP-обміну.
- `SecureMessaging.Tests` — тести.
- `compose.yaml` — конфігурація запуску Keycloak.

## Локальний запуск

### 1. Keycloak

У Docker Desktop запустити сервіси з `compose.yaml`.

Відкрити `http://localhost:8080` та налаштувати realm `oidc-lab`.

Створити клієнтів:

**`lab-spa`**
- Client authentication: Off
- Standard flow: On
- PKCE: S256
- Valid redirect URI: `http://localhost:4200/`
- Web origin: `http://localhost:4200`
- Audience mapper для access token: `lab-api`

**`lab-console`**
- Client authentication: On
- Service account roles: On
- Standard flow, Implicit flow та Direct access grants: Off
- Client authenticator: Client ID and Secret
- Audience mapper для access token: `lab-api`

У Realm settings → Login увімкнути User registration.

### 2. Web API

Відкрити рішення у Visual Studio, вибрати `SecureMessaging.Api` як startup project і запустити.

Адреса API: `https://localhost:7130`.

API використовує JWT Bearer Authentication та перевіряє issuer, audience, підпис і строк дії токена.

### 3. React SPA

Відкрити `SecureMessaging.Web`, встановити залежності через `npm install` (при першому запуску) та запустити через `npm run dev`.

Адреса: `http://localhost:4200`.

У браузері можна зареєструватися, увійти через Keycloak, надсилати зашифровані повідомлення, переглядати сесії та HTTP-журнал.

### 4. Консольний клієнт

Для клієнта `lab-console` отримати Client secret у Keycloak.

Задати локальну змінну середовища:

`LAB_CONSOLE_CLIENT_SECRET`

Відкрити `SecureMessaging.Client` у Visual Studio та запустити.

Консольний клієнт отримує access token через OAuth 2.0 Client Credentials, додає його до запитів як Bearer token та автоматично отримує новий токен перед завершенням строку дії.

Секрет клієнта не слід зберігати в репозиторії.

## Основні можливості

- Реєстрація, вхід та вихід через Keycloak.
- Authorization Code Flow із PKCE для React SPA.
- Client Credentials Flow для консольного клієнта.
- JWT Bearer Authentication для Web API.
- Створення RSA/AES-сесій та обмін зашифрованими повідомленнями.
- Перевірка цілісності повідомлень.
- Автоматичне відновлення криптографічної сесії після HTTP 440.
- Перегляд криптографічних сесій через `GET /api/sessions`.
- Візуалізація HTTP-запитів та відповідей у React SPA.

## Перевірки

У локальному середовищі перевірено:

- HTTP 401 для запиту до API без Bearer token.
- HTTP 401 для ID token замість access token.
- HTTP 200 для запиту з правильним access token.
- Отримання access token консольним клієнтом через Keycloak.
- Відхилення неправильного client secret.
- Успішний обмін зашифрованими повідомленнями.
- Відновлення AES-сесії після HTTP 440.

Під час тесту неправильного `client_secret` Keycloak повернув HTTP 401 з OAuth-помилкою `unauthorized_client`.