# SSO PHP

Самостоятельный single-tenant SSO/Identity Provider на PHP 7.4–8.5, Yii2, PostgreSQL 17, nginx и Vue 3. Сервис поддерживает локальную, LDAP- и федеративную аутентификацию, OAuth 2.0/OpenID Connect, MFA, управление сессиями, RBAC, аудит и административный интерфейс.

## Возможности

- Локальная, LDAP- и федеративная аутентификация, bootstrap первого администратора.
- HttpOnly SSO-сессии, Bearer JWT, TOTP MFA, recovery codes и управление сессиями.
- OAuth 2.0 Authorization Code с PKCE S256, refresh rotation, client credentials, revoke, introspect и consent.
- OIDC Discovery, JWKS, RS256 ID Token, UserInfo и RP/back-channel logout.
- Управление пользователями, ролями, permissions, группами, OAuth-клиентами и провайдерами; аудит различает user, OAuth client и system principals.
- LDAP group mappings строго привязаны к provider, а обновление LDAP provider сохраняет все пропущенные поля и существующий пароль.
- Federation providers имеют тип `oidc` и настраиваются явными authorize/token/UserInfo endpoints; встроенных Google/GitHub presets нет.
- Machine-токены `client_credentials` ограничены явным allowlist операций чтения, LDAP test и ротации signing key; остальные изменения требуют пользователя.
- Access tokens разделены по назначению (`first_party_access`, `oauth_access`, `client_credentials`) и всегда проверяются по issuer, audience, временным claims, состоянию principal и revocation.
- Vue admin UI, health probes, Prometheus metrics, cleanup и ротация зашифрованных секретов.

## Быстрый старт

Все команды выполняются в Docker; локальные PHP и Composer не требуются.

По умолчанию образы используют PHP 8.4. Версия задаётся build-параметрами `PHP_VERSION` и `PHP_DEBIAN_SUITE`; для PHP 7.4/8.0 нужен `bullseye`, для PHP 8.1–8.5 — `bookworm`. Например:

```bash
PHP_VERSION=7.4 PHP_DEBIAN_SUITE=bullseye docker compose build app test
PHP_VERSION=8.5 PHP_DEBIAN_SUITE=bookworm docker compose build app test
```

В PowerShell перед сборкой задайте `$env:PHP_VERSION='7.4'` и `$env:PHP_DEBIAN_SUITE='bullseye'`. Эти параметры выбирают интерпретатор при сборке, поэтому после изменения требуется пересобрать app и test. Для запуска используйте одинаковую версию app, migrate и остальных operations-задач. Для архивного Bullseye Dockerfile использует `archive.debian.org` с проверкой подписей, без проверки срока актуальности архивного индекса. Образы включают LDAP, PDO PostgreSQL, mbstring и OpenSSL; хеширование паролей требует Argon2id. Composer разрешает зависимости относительно PHP 7.4.33, а `composer check-platform-reqs` проверяет фактический интерпретатор и расширения без подмены platform.

```bash
cp .env.development.example .env.development
make build
make up-development
```

Приложение доступно на `http://localhost:8080`, локальный HTTPS proxy — на `https://localhost:8443`, PostgreSQL — на `localhost:5433`.

Порты `8080` и `5433` публикует только `docker-compose.development.yml`, который автоматически подключает `make up-development`. Production Compose с файлом `docker-compose.production.yml` публикует только TLS entrypoint `8443`; внутренние HTTP и PostgreSQL доступны лишь в Docker networks.

`.env.development.example` предназначен только для разработки. `.env.example` задаёт fail-closed production-конфигурацию: перед запуском необходимы уникальные secrets, нестандартный пароль БД, HTTPS issuer и PostgreSQL `sslmode=verify-full` с доверенным CA. Production secrets следует передавать через `*_FILE` и read-only mounts. Для production обязательно подключайте `docker-compose.production.yml`. Команды `make up`, `make migrate`, `make cleanup` и `make deployment-check` подключают его автоматически.

## Первая установка и восстановление доступа

На выделенном узле скопируйте `.env.example` в `.env`, задайте внешний HTTPS issuer, API audience и ожидаемый issuer. Каталог `SSO_SECRET_DIR` должен находиться вне репозитория и контекста Docker. Для объединения конфигураций нужен Compose с поддержкой `!override`. До запуска проверьте итоговую конфигурацию командой `docker compose -f docker-compose.yml -f docker-compose.production.yml config --quiet`.

- В `database-tls/` и `https-tls/` положите разные пары `server.crt` с цепочкой и `server.key`. SAN базы должен содержать `postgres`, SAN HTTPS — публичное имя. Закрытые ключи доступны только UID 999 и 101 соответственно, режим 0600. Не помещайте ключи CA на сервер.
- Подготовьте `postgres-ca.pem`, `ldap-ca.pem`, `postgres-password`, `jwt-secret` и `encryption-key`. Для каждого секрета используйте независимое случайное значение не короче 32 байт. У PHP (UID 33) должен быть доступ на чтение своих файлов и CA. Суперпользователь PostgreSQL получает отдельный пароль.
- В `runtime-url`, `migrator-url` и `cleanup-url` укажите по одному URL вида `postgres://sso_runtime:<URL-encoded-password>@postgres:5432/sso?sslmode=verify-full&sslrootcert=/run/secrets/postgres-ca`. Подставьте роль `sso_runtime`, `sso_migrator` или `sso_cleanup` и её уникальный пароль. Удалите прямые значения переменных при использовании `*_FILE`.
- Следующие команды рассчитаны на новый выделенный кластер. Скрипт ролей запускается один раз, интерактивно запрашивает пароли четырёх ролей. Восстановление схемы выполняет оператор от имени владельца. Роль `sso_backup` предназначена только для чтения. Сетевой доступ к другим базам закрывает `pg_hba.conf`.

```bash
export COMPOSE_FILE=docker-compose.yml:docker-compose.production.yml
make build build-test
docker compose up -d --wait postgres
docker compose exec -u postgres postgres psql -d sso -f /operator/roles.sql
make migrate
docker compose exec -T -u postgres postgres psql -d sso -f /operator/grants.sql
make deployment-check
docker compose run --rm -T app php yii operator/initialize admin admin@example.org < /run/operator/admin-password
make up
unset COMPOSE_FILE
```

Передайте пароль первой строкой из защищённого источника через stdin. Не указывайте его в аргументах, URL или истории команд. При первом входе сохраните TOTP и одноразовые коды восстановления. В production MFA для роли admin обязательна, включая наследование через группы. В тестовой среде политику включает `SSO_ADMIN_MFA=1`.

При утрате факторов после независимой проверки личности оператор выполняет `php yii operator/reset-factor USERNAME` в контейнере app. Для восстановления административного доступа к существующей локальной записи используется `php yii operator/recover USERNAME` с новым паролем через stdin. Эта команда активирует запись и назначает admin. Обе команды отзывают сессии, токены, коды и одноразовые ссылки, требуют повторной настройки MFA и записывают событие аудита. Ограничьте доступ к CLI и фиксируйте имя оператора в журнале инфраструктуры. Если удалены все локальные записи, восстановите проверенную копию или создайте локальную запись по утверждённой процедуре администратора БД. Не очищайте `installation`.

При обновлении до `m261223_000015_secure_login` остановите запись. Оставьте включённым максимум один LDAP-каталог. Для ранее импортированных записей после проверки владельца внесите в `users.ldap_subject` значение entryUUID в нижнем регистре или hex исходных 16 байт objectGUID. Автоматического связывания по логину нет. Миграция отключает прежние OIDC-провайдеры. Проверьте прежние связи, укажите issuer, JWKS URL и scope openid, затем включите провайдеры. Примените grants.sql заново. Обратная миграция удаляет контекст входа, поэтому до обновления необходима резервная копия.

Миграции m261224_000016_delivery, m261224_000017_sessions и m261224_000018_session_clients требуют повторного применения grants.sql. Вторая миграция отзывает прежние refresh и неиспользованные authorization codes. После обновления запускайте delivery-worker вместе с app. Для внешнего SMTP в production требуются STARTTLS и проверка сертификата. При настройке SSO_SMTP_HOST задайте SSO_SMTP_STARTTLS=1. Отслеживайте sso_outbox_oldest_seconds и sso_outbox_failed. Для ротации encryption key остановите worker вместе с остальными writers.

Параметр SSO_SESSION_IDLE_TTL задаёт время бездействия в секундах. Сроки и правила отзыва описаны в ARCHITECTURE.md. Лимит по IP дополняется лимитом по идентификатору аккаунта, challenge, client или provider. Время хранения bucket соответствует полному восстановлению capacity. На HTTPS действуют ограничения 20 соединений с IP, 200 суммарно, размер тела 1 МиБ и таймаут чтения заголовков и тела 10 секунд. Доступно четыре процесса FPM с ограничением запроса 30 секунд. Для Argon2id выделяйте минимум 64 МиБ на одновременно выполняемый hash сверх памяти приложения. При обновлении PHP для нестандартной версии задайте PHP_DIGEST из CI-матрицы вместе с PHP_VERSION и PHP_DEBIAN_SUITE.


При смене сертификатов сначала распространите доверенные CA, затем замените пары ключей и цепочек. Проверьте права, выполните `SELECT pg_reload_conf()` через локальный psql и `nginx -t`, затем `nginx -s reload` на HTTPS proxy. При замене смонтированных файлов пересоздайте потребителей. Проверьте новые соединения и smoke до удаления старого доверия. Для smoke задайте в оболочке `SSO_SMOKE_ENV` с путём к отдельному защищённому env-файлу с `SSO_ISSUER` и `SSO_DEPLOYMENT_SMOKE_*`. Используйте доверенный системный CA, не отключайте проверку TLS. В CI `sh scripts/ci/secure-stack.sh` проверяет отдельный тестовый кластер, права, конкурентную инициализацию, истечение и ротацию сертификатов, вход, PKCE, refresh и выход.

При обнаружении секрета остановите публикацию, отзовите его у источника, выпустите замену, отзовите затронутые сессии и проверьте аудит. Для ключа шифрования сначала выполните проверенный перенос зашифрованных данных с сохранением доступа к старому ключу в изолированном хранилище. Удалите или изолируйте затронутые образы, кеши, логи и артефакты, пересоберите их из очищенного дерева. Перед публикацией повторите сканирование и проверку слоёв `sh scripts/ci/image_secrets.sh` на чистом коммите.

## Проверки

```bash
make build
make build-test
make quality
make migration-check
make unit
make phpunit-integration
make coverage
make integration
make integration-client
make integration-broker
make integration-ldap
make audit
```

Базовые команды без `make`:

```bash
docker compose --profile test run --rm --no-deps test composer lint
docker compose --profile test run --rm --no-deps test composer test:unit
docker compose --profile test run --rm test sh -lc "php yii migrate --interactive=0 && composer test:integration"
```

Test service всегда задаёт отдельный `SSO_ENV=test` и не зависит от локального `.env`. Production-проверки намеренно запрещают невалидные TTL, лимиты и URL, слабые secrets, стандартные credentials и PostgreSQL без `sslmode=verify-full` и доверенного CA.

CI проверяет PHP 7.4, 8.0, 8.1, 8.2, 8.3, 8.4 и 8.5 отдельно: production/test build, platform requirements, PHP-FPM config, синтаксис, unit/integration, миграции и HTTP OAuth/OIDC/broker/LDAP flows. Для локальной проверки выбранной версии после сборки выполните `make runtime-check php-compatibility integration-ldap` (без make: `docker compose --profile test run --rm test sh scripts/ci/php_compatibility.sh`). Старые ветки интерпретатора требуют отдельно сопровождаемого окружения с исправлениями безопасности; совместимость приложения не продлевает поддержку PHP.

В Docker-окружении с PHP CLI и теми же расширениями можно вызвать `sh scripts/ci/php_compatibility.sh --cli`: все проверки приложения сохраняются, проверка конфигурации PHP-FPM заменяется выводом версии CLI. Матрица CI использует стандартный режим с обязательной проверкой PHP-FPM.

## Подключение других PHP-приложений

Это приложение развёртывается как центральный Identity Provider с постоянным HTTPS issuer, доступным и браузерам, и PHP-серверам клиентов. Каждое приложение регистрируется отдельным confidential OAuth client с точными callback/post-logout URI и scopes openid, profile, email. Для своих доверенных приложений можно явно включить skip_consent; иначе требуется предварительный consent.

Клиентский Composer-пакет находится в соседнем проекте [sso-client](../sso-client/README.md): в нём есть пошаговая настройка сети, Yii2-компонент, готовый Identity, вариант интеграции с существующей моделью User и пример обычного PHP. Его код не обращается к БД этого сервера. Секрет клиента хранится только в подключаемом приложении.

Браузерный вход начинается с /login?continue=... . Страница принимает continuation только к локальному /oauth2/authorize, после входа, MFA или восстановления SSO-сессии возобновляет этот запрос. Federation broker возвращает на ту же страницу с сохранением проверенного OAuth-контекста. Валидация client_id, redirect_uri, scopes и PKCE остаётся на authorize endpoint.

## Конфигурация

Полный шаблон и пояснения находятся в `.env.example`. Основные группы настроек:

- `SSO_ENV`, `SSO_ISSUER`, `SSO_API_AUDIENCE` — среда и публичные OAuth/OIDC identifiers.
- `SSO_DATABASE_URL` — PostgreSQL DSN; production требует `sslmode=verify-full` и читаемый `sslrootcert`.
- `SSO_JWT_SECRET`, `SSO_ENCRYPTION_KEY` — независимые secrets длиной не менее 32 символов.
- `SSO_ACCESS_TOKEN_TTL`, `SSO_SESSION_TTL`, `SSO_REFRESH_TOKEN_TTL` — сроки жизни артефактов.
- `SSO_COOKIE_SECURE`, `SSO_MAX_BODY_BYTES`, `SSO_RATE_LIMIT_*` — browser/request security и rate limits.
- `SSO_TRUSTED_PROXIES` — точный список IP/CIDR reverse proxies, от которых принимаются `X-Forwarded-For`, `Host`, `Proto` и `Port`; заголовки от остальных peers игнорируются.
- `SSO_OUTBOUND_*`, `SSO_LDAP_*`, `SSO_SMTP_*` — политики и ограничения внешних соединений.
- `SSO_AUDIT_RETENTION_DAYS`, `SSO_CLEANUP_*` — retention и cleanup scheduler.
- `SSO_METRICS_ALLOWED_CIDRS`, `SSO_METRICS_BEARER_TOKEN` — защита `/metrics`.

Не коммитьте `.env`, ключи, сертификаты, client secrets и резервные копии.

## Эксплуатация

Основные операции:

```bash
make cleanup
make deployment-check
make db-invariant-check
make encryption-key-rotate-dry-run
make encryption-key-rotate
make backup-restore-test
make smoke
make smoke-authenticated
```

### Развёртывание и изменение схемы

Миграция m261124_000014_preserve_refresh_auth_time добавляет refresh_tokens.auth_time: ID Token сохраняет время исходного гранта при всех ротациях. Существующие OIDC refresh grants отзываются, поскольку их исходное auth_time восстановить нельзя; этим пользователям понадобится повторный вход. Не откладывайте миграцию до первого refresh — deployment-check проверяет новый столбец и constraint.

1. Зафиксируйте версию или digest образа, создайте резервную копию и проверьте её через `make backup-restore-test`.
2. Для изменений, несовместимых с параллельной записью, включите maintenance mode и остановите writers.
3. Примените миграции отдельной operations-задачей:

   ```bash
   make migrate
   ```

4. До запуска новой версии выполните `make deployment-check`: проверка fail-closed сверяет обязательные таблицы, столбцы, constraints, triggers и индексы, а также диагностирует нарушения DB-модели пользователей, OAuth clients и signing keys.
5. Запустите приложение, проверьте readiness, `make smoke` и `make smoke-authenticated`, затем выключите maintenance mode.

Перед миграциями нормализации email необходимо заранее устранить адреса, совпадающие после `trim + lowercase`: такие конфликты намеренно не разрешаются автоматически. Откат приложения и обратимые миграции выполняются только после остановки writers; необратимые изменения восстанавливаются из проверенной резервной копии.

Если `deployment-check` сообщает `database.invariants` как repairable drift, сначала сохраните backup и остановите writers. `make db-invariant-check` повторно показывает только безопасные счётчики, а `make db-invariant-repair` атомарно нормализует данные: блокирует учётные записи без пригодного способа входа, отключает confidential clients без известного secret, удаляет неподдерживаемые signing keys и восстанавливает ровно один active RS256 key. Команда не печатает hashes, secrets или key material; после неё обязательны повторные `make deployment-check` и smoke-проверки.

Миграция усиления MFA удаляет старые 40-битные recovery codes: преобразовать быстрый SHA-256 hash в безопасный Argon2id без исходного кода невозможно. После обновления пользователи с включённым MFA должны войти с TOTP и выпустить новый набор recovery codes. Enable и disable MFA отзывают все access/refresh tokens и browser sessions, поэтому после успешной операции требуется повторный вход.

### Резервное копирование и восстановление

- Создавайте ежедневный зашифрованный логический dump и храните его в отдельном fault domain; рекомендуемое хранение — 35 ежедневных и 12 ежемесячных копий.
- Не реже раза в квартал выполняйте restore drill во временную БД и проверяйте критические таблицы, ограничения и возможность запуска приложения.
- При восстановлении включите maintenance mode, остановите writers, восстановите БД, примените только требуемые миграции, выполните smoke-проверки и лишь затем верните трафик.
- Целевые значения: RPO не более 24 часов и RTO не более 4 часов; более строгие требования должны обеспечиваться инфраструктурой и более частыми копиями.

### Резервное копирование и выпуск

На выделенном узле подключите внешнее хранилище к SSO_BACKUP_DIR. Назначьте ежедневный запуск sh scripts/backup.sh через планировщик хоста. SSO_BACKUP_ALERT_COMMAND указывает исполняемый обработчик ошибки. Доступ к каталогу и файлам backup-service, backup-pass, postgres-ca.pem и backup-certificate.pem в SSO_SECRET_DIR нужен UID 999. Файл backup-service содержит секцию [backup] с host=postgres, dbname=sso и user=sso_backup. Файл backup-pass имеет формат pgpass и режим 0600. Закрытый ключ сертификата копирования храните отдельно. Открытый сертификат должен поддерживать шифрование CMS. Задайте SSO_BACKUP_KEY_VERSION, SSO_APP_DIGEST и SSO_WEB_DIGEST. Сохраняйте соответствующие версии ключей JWT и шифрования, сертификатов и конфигурации в независимом хранилище. Размер tmpfs должен вмещать весь dump. Копии сохраняются 30 дней. Проверяйте возраст последней копии и отказы планировщика независимо от приложения.

В изолированном кластере подготовьте пустую БД sso_restore_* и запустите docker/postgres/restore.sh в PostgreSQL-контейнере с RESTORE_PATH, RESTORE_DATABASE, доступом к ключу /run/secrets/backup-private и сертификату /run/secrets/backup-certificate. Восстановите конфигурацию по manifest, проверьте контрольные суммы, database invariants, расшифровку и подпись. Перед открытием трафика смените JWT secret и выполните php yii operator/invalidate-after-restore. Команда удаляет сессии, одноразовые ссылки, recovery codes, challenge, очередь и OAuth grants. Для пользователей с MFA потребуется повторная настройка. Оповестите RP о принудительном завершении сеансов и владельцев учётных записей о повторном входе. Проверьте доступы и изменения паролей после даты снимка. Зафиксируйте время восстановления и возраст снимка.

Выпуск выполняется из проверенного checkout после quality gate. Скрипт scripts/release.sh требует GITHUB_SHA, SSO_REGISTRY, SSO_RELEASE_KEY и SSO_RELEASE_PUBKEY, установленный cosign и SBOM для обоих образов. Подписанная пара фиксируется в release.manifest и release.bundle. Для scripts/deploy.sh укажите пути SSO_RELEASE_MANIFEST и SSO_RELEASE_BUNDLE, точные образы по digest, SSO_SMOKE_ENV и SSO_INGRESS_COMMAND. Внешний обработчик должен закрыть публичный трафик по drain, сохранить доступ к стенду для smoke и открывать трафик только по resume. Скрипт блокирует параллельный запуск на одном хосте, останавливает writers, выполняет backup, миграцию, повторное применение grants, deployment-check и smoke. Проверяйте результат на staging до продвижения. При совместимой схеме допускается возврат предыдущей подписанной пары. При несовместимой схеме требуется восстановление согласованной копии и ключей. При ошибке оставьте ingress закрытым до проверки. Срок исправления critical составляет 24 часа, high — семь дней. Изменяемые apt-репозитории требуют отдельного snapshot для побитовой воспроизводимости.

### Наблюдение и нагрузка

Импортируйте scripts/ci/dashboard.json в Grafana и подключите scripts/ci/alerts.yml к Prometheus. Для метрик PostgreSQL, диска и TLS нужны отдельные exporters. Подключите Alertmanager к дежурному эксплуатации, владельцу SSO и службе безопасности. Цель доступности login, token и authorize составляет 99,9% за 30 дней, бюджет ошибок 0,1%, порог p95 — одна секунда. При отказе БД остановите приём трафика и проверьте подключения, блокировки и readiness. При компрометации ключа или учётной записи отзовите доступ, смените секреты и проверьте аудит. При переборе проверьте rate limits и доверенные proxy. При отказе LDAP или IdP проверьте TLS, DNS и состояние провайдера. Сбой SMTP задерживает доставку, контролируйте возраст очереди. Для связи событий используйте request ID. Ограничьте доступ к внешнему хранилищу журналов и включите защиту от изменения.

Для измерения входа запустите SSO_LOAD_WORKERS=4 SSO_LOAD_ITERATIONS=10 sh scripts/ci/secure-stack.sh. Изолированный стенд включает PostgreSQL 17, PHP 8.4, четыре процесса FPM и HTTPS с доверенным CA. В коротком прогоне 24 декабря 2026 года получено по 40 запросов каждого вида. Для успешного входа p50/p95/p99 составили 837/1194/1293 мс, для неверного пароля 807/1264/1448 мс, для неизвестного пользователя 830/1273/1617 мс. Всего 120 запросов за 31,58 секунды с подготовкой пользователей. Порог p95 превышен. Результат ограничен этим стендом и не задаёт производственную пропускную способность.

Для forgot при двух клиентах и 12 запросах на категорию медиана и p95 составили 179/272 мс для неизвестного аккаунта, 154/309 мс для заблокированного, 160/242 мс для внешнего и 147/253 мс для локального. Во всех случаях ответ был одинаковым. Отдельно проверяйте задержки при отказе БД. Команда make integration-smtp использует локальный сервер STARTTLS и проверяет повторную доставку после временного отказа и остановки worker после принятия письма.


### Наблюдаемость и регламент

Приложение пишет структурированные JSON-логи в stderr и связывает их через `X-Request-ID`. `/metrics` должен быть закрыт CIDR allowlist и/или bearer token. Cleanup удаляет в том числе истёкшие одноразовые состояния federation broker. Настройте оповещения как минимум на недоступность readiness, рост 5xx и ошибок входа, исчерпание rate limit, просроченный cleanup, ошибки отправки почты и приближение срока действия signing keys.

Раздел `Operations` административного UI показывает fail-closed operational summary для БД, signing keys и cleanup. `ready` требует успешной пробной подписи active key и cleanup не старше двух `SSO_CLEANUP_INTERVAL`; компонентные статусы не содержат тексты внутренних ошибок. Кнопка ротации создаёт новый active key, а прежний оставляет в JWKS со статусом `retiring` до завершения grace period. В разделе аккаунта пользователь может отозвать OAuth consent, а в карточке пользователя администратор — проверить и удалить federated identity link, если это не последний доступный способ входа.

Signing/JWT keys и credentials БД, SMTP и LDAP следует ротировать не реже раза в 90 дней; encryption key — не реже раза в год и после инцидента. Перед сменой encryption key обязательны backup и dry run; apply выполняется без параллельных writers, а прежний ключ сохраняется до проверки новой конфигурации и резервной копии.

## Сообщение об уязвимости

Не публикуйте secrets и эксплуатационные детали в открытом issue. Передайте сообщение владельцам проекта по приватному каналу, указав затронутую версию, воспроизводимый сценарий, ожидаемое влияние и безопасный способ проверки.

## Документация

- [ARCHITECTURE.md](ARCHITECTURE.md) — границы системы, security model и нормативный HTTP/API-контракт.
- [Administrative/account OpenAPI](contracts/openapi-admin.json) и [OAuth/OIDC OpenAPI](contracts/openapi-oauth.json) — машиночитаемые OpenAPI 3.1 контракты; каждый administrative/account resource, input, array, page и consent payload описан строгой отдельной schema, `composer verify:contracts` проверяет синхронность контрактов с router, status codes, response schemas и security schemes, включая применимые `400/404/409/500`, обязательные `401/403` для permission-protected административных операций и `429` для всех `rateLimitedRoutes`, а deployment smoke и account/consent/operations/OAuth-client/users/RBAC/audit/LDAP/federation integration-flow валидируют реальные ключевые request/response payload по этим схемам.
- Administrative list responses содержат `items` и `pagination`, а ошибки `/api/v1` — строковые `error` и стабильный машинный `code`; точные схемы и HTTP statuses определены в OpenAPI.
- [PLAN.md](PLAN.md) — только незавершённые и явно отложенные работы.
- [AGENTS.md](AGENTS.md) — правила разработки и сопровождения репозитория.

## Цепочка поставки

CI собирает production/test images, проверяет миграции fresh/upgrade/rollback, PSR-12, PHPStan, unit/integration/coverage и protocol smoke flows. Также обязательны Composer audit, secret/document/asset checks, SPDX SBOM и vulnerability scan. Production image собирается без dev dependencies и тестовых файлов; для обновления базовых образов используйте pull build и фиксируйте проверяемую версию.

`make browser-smoke` запускает изолированный Chromium/Playwright-сценарий административного UI: bootstrap и login, восстановление browser session после reload, клавиатурную навигацию, destructive confirmation, loading/error states и мобильный viewport. В desktop и mobile состояниях axe-core проверяет применимые правила WCAG 2.0/2.1 A/AA. Browser runner входит только в профиль `browser` и не включается в production image.
