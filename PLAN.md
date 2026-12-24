# План доведения SSO PHP до production-ready

## Порядок выполнения и правила закрытия

План актуализирован 23 декабря 2026 года по PHP-коду, Docker-конфигурации, миграциям, OpenAPI, тестам и эксплуатационной документации. Здесь хранится только незавершённая и явно отложенная работа. Наличие реализации или теста само по себе не подтверждает production-готовность: полный CI, нагрузочные испытания и восстановление нужно выполнить для конкретного релизного артефакта.

- Сначала выполнить P1 (функциональная и эксплуатационная готовность), затем P2 (сопровождаемость и окончательная приёмка). Указанные зависимости определяют порядок связанных работ.
- Для каждого шага назначить ответственного, оценить трудозатраты после уточнения решения и приложить к ревью воспроизводимые результаты проверок. Завершённые пункты удалять из этого файла.
- Для security/functional изменений проверять успех, ошибочные данные, отсутствие прав, replay и конкуренцию там, где применимо; для транзакций — откат при отказе обязательного побочного действия.
- Все проверки выполнять в Docker с явным `SSO_ENV=test` и отдельной тестовой БД. Production fail-closed проверки не ослаблять, production credentials в CI не использовать.
- Изменения поведения отражать в `ARCHITECTURE.md`, OpenAPI и contract tests; настройки, команды и регламенты — в `README.md` и `.env.example`. Новые корневые документы не создавать.
- Опираться только на PHP-приложение, его контракт и стандарты. Историческая совместимость не является требованием. Новые зависимости добавлять с обоснованием необходимости и сопровождения.

## P1 — функциональная надёжность и эксплуатация

### 8. Закрыть гонки lifecycle и транзакционность account-операций

Основание: `AccountService::updateProfile()` сохраняет профиль до audit без общей транзакции; `changePassword()` проверяет старый пароль до транзакции; reset не инвалидирует остальные действующие password-reset ссылки.

- [ ] Сделать profile mutation и обязательный audit атомарными; унифицировать principal и безопасную обработку ошибок.
- [ ] Проверять актуальные status/source/password version под блокировкой при change/reset/verify; сериализовать операции с admin update, блокировкой и удалением пользователя.
- [ ] После смены/сброса пароля инвалидировать остальные reset grants; зафиксировать правила повторной отправки и привязки verification к текущему email, сохранив существующее удаление verification tokens при admin email update.
- [ ] Проверить точность `tokens_invalid_before` на границах секунды и гонки issuance/revocation, чтобы токен после блокировки/смены пароля не восстанавливал доступ.
- [ ] Добавить гонки двух смен пароля, reset против блокировки/смены email, replay старой ссылки и fault injection аудита/БД.

Критерий: операция проверяет актуальное состояние, старые credentials/recovery-ссылки не восстанавливают доступ, rollback не оставляет частичные изменения.

### 9. Сделать email recovery надёжным и устойчивым к enumeration

Основание: `AccountService` фиксирует token до синхронного SMTP-вызова; `forgotPassword()` игнорирует результат отправки, повторная доставка не предусмотрена.

- [ ] Добавить транзакционный outbox и worker с ограниченными retry/backoff, сроком доставки и очисткой. Секретные ссылки в outbox шифровать, ограничить доступ и TTL.
- [ ] Сохранить одинаковые ответы для неизвестного/неактивного/внешнего пользователя; проверить утечки через timing, SMTP-задержки и различие ошибок.
- [ ] Добавить лимиты по аккаунту/получателю наряду с IP, защиту от массовой рассылки и UI повторной отправки.
- [ ] Проверить остановку worker после отправки до acknowledgement, SMTP-отказы, истечение/отзыв token до отправки и запрет plaintext SMTP для внешней production-доставки.

Критерий: временный SMTP-сбой не теряет запрос, повторное выполнение безопасно, возраст очереди и окончательные отказы наблюдаемы. Зависит от шага 8.

### 10. Уточнить session lifetime, revocation и глобальный logout

Основание: сессии имеют абсолютный TTL без idle timeout; back-channel отправляется синхронно однократно и только клиенту из `id_token_hint`, без учёта остальных RP сессии.

- [ ] Ввести idle/absolute timeout, строгий профиль для администраторов и максимальный lifetime refresh family; rotation не должна продлевать family бесконечно.
- [ ] Зафиксировать logout current/all, отзыв consent и глобальный SSO logout, включая срок принятия ранее выданного access token внешним resource server.
- [ ] Хранить связь SSO session с RP, исходным auth context и `sid` при выбранном профиле; уведомлять все затронутые RP через надёжную очередь после локальной транзакции.
- [ ] Проверять back-channel response, ограничивать retries/время, исключить зависимость локального logout от доступности RP; описать обработку дубликатов на стороне RP.
- [ ] Проверить несколько RP/browser sessions, недоступный RP, повтор logout token, revoked consent и гонку refresh/logout.

Критерий: отзыв имеет явный проверенный контракт, глобальный выход охватывает все заявленные RP, отказ одного RP не блокирует локальный выход. Зависит от шага 9.

### 11. Подтвердить защиту от перебора и истощения ресурсов

Основание: route limits используют route/IP, Argon2id выполняется синхронно с фиксированной стоимостью; bucket хранится две минуты независимо от refill.

- [ ] Проверить account/IP/client/provider limits для login, MFA, reset, broker и token endpoints; учесть NAT, распределённый перебор, lockout abuse и недоверенные forwarded headers.
- [ ] Согласовать TTL bucket с capacity/refill и cleanup, чтобы удаление ещё не восстановленного bucket не обнуляло лимит; проверить минимально разрешённые настройки.
- [ ] Добавить ingress-limit на соединения/тело/время запроса и бюджет дорогих операций; измерить Argon2id под нагрузкой и обеспечить безопасный rehash при обновлении параметров.
- [ ] Проверить password policy для Unicode, длинных вводов и распространённых скомпрометированных паролей; выбрать локальный blocklist без передачи plaintext password внешнему сервису.
- [ ] Измерить различимость неизвестного пользователя и неверного пароля; добавить защиту, не создающую дополнительный DoS.

Критерий: опубликованы проверенные limits и бюджеты; публичные endpoints не позволяют исчерпать FPM/DB и не раскрывают аккаунты через очевидные различия ответа.

### 12. Подтвердить совместимость OAuth/OIDC независимыми проверками

- [ ] После шага 10 составить матрицу профиля: Code + S256, public/confidential clients, refresh, client credentials, Discovery, JWKS, UserInfo, consent и logout.
- [ ] Проверить профиль независимым OIDC conformance suite и двумя RP-библиотеками; добавить запуск в Docker и устранить применимые failures.
- [ ] Расширить HTTP negative tests на повторные/неоднозначные параметры, Content-Type, client authentication, scopes, cache headers, ошибки redirect и `WWW-Authenticate`.
- [ ] Проверить минимизацию claims по scopes и отсутствие переноса произвольных profile attributes в права/claims без явного mapping.
- [ ] Сверить Discovery/OpenAPI с фактическими возможностями; ограничения на state/nonce описать как профиль. Не заявлять сертификацию без отдельной процедуры.

Критерий: воспроизводимый отчёт conformance и RP interoperability не содержит необработанных ошибок для заявленного профиля.

### 13. Подготовить процесс поставки и отката релиза

Основание: quality workflow проверяет локальный `latest`, генерирует SBOM и сканирует app image; публикация, подпись, promotion и проверка того же digest при deployment не определены.

- [ ] Закрепить Actions по SHA, base images по digest и версии PECL/browser tooling; автоматизировать контролируемые обновления. Учесть изменяемые apt-репозитории при требованиях к воспроизводимости.
- [ ] Выпускать app/web одной согласованной версией с commit SHA, digest, SBOM и provenance; сканировать все production images, подписывать и проверять артефакты перед deployment.
- [ ] Проверять Composer dev dependencies и browser npm lock; добавить расписание audit/rebuild и сроки исправления уязвимостей. Исключения scanner ограничивать по времени.
- [ ] Автоматизировать preflight → maintenance/drain → backup → single migrator → deployment-check → smoke → возврат трафика. Не выполнять миграции конкурентно с writers.
- [ ] Разделить rollback приложения и восстановление схемы/данных; описать, какие изменения допускают откат версии, а какие требуют restore. Проверять предыдущий поддерживаемый релиз и целевой артефакт на staging.
- [ ] Сохранять отчёты тестов/coverage/scan и digest в CI, включая падения; подтвердить обязательность quality gate настройками защищённой ветки.

Критерий: в production продвигается проверенный digest, релиз и откат воспроизводимы.

### 14. Превратить backup-рекомендации в проверенную систему восстановления

Основание: `test-backup-restore.sh` проверяет ephemeral dump и структуру/счётчики, но не обеспечивает расписание, внешнее хранение, восстановление secrets и функциональный вход после restore.

- [ ] Автоматизировать зашифрованные копии с внешним fault domain, retention, checksum и alert; RPO ≤ 24 часов и RTO ≤ 4 часов из `README.md` подтвердить замерами.
- [ ] Хранить отдельно восстанавливаемые версии encryption/JWT keys, сертификаты и конфигурацию с привязкой к схеме/образу; восстановление БД без ключей считать неуспешным.
- [ ] Выполнять изолированный drill: поднять приложение, проверить DB invariants, decrypt/signing round trip, login/MFA, OAuth и provider credentials через безопасные fixtures.
- [ ] Предотвратить оживление отозванных сессий, recovery codes и использованных grants после restore; реализовать процедуру массовой инвалидизации и уведомлений.
- [ ] Для более строгих требований отдельно выбрать PITR/WAL и HA PostgreSQL, измерить failover и стоимость; реплику не считать заменой backup.

Критерий: восстановление из внешней копии и отдельного хранилища ключей проходит в пределах RPO/RTO без исходного работающего узла.

### 15. Подготовить мониторинг и реагирование к эксплуатации

Основание: metrics, JSON-логи, readiness и cleanup status уже есть; готовых dashboard/alert rules и проверенной цепочки оповещений в репозитории нет.

- [ ] Зафиксировать SLI/SLO доступности/latency login/token/authorize, ожидаемые объёмы и error budget; отдельно описать деградацию IdP/LDAP/SMTP.
- [ ] Добавить dashboards и проверяемые alerts на 5xx/latency, DB connections/locks/disk, FPM saturation, cleanup/outbox lag, provider/mail failures, TLS expiry и signing keys.
- [ ] Проверить inflight gauge и DB-backed metrics при kill worker/rollback/restart; исключить зависшие значения и влияние отказа telemetry на ответ приложения.
- [ ] Настроить внешнее хранение логов/audit с доступами, retention и защитой от изменения; проверить redaction URL/query/header/body с code, token, password и secrets.
- [ ] Добавить в `README.md` адресатов и процедуры для отказа БД, компрометации ключа/администратора, перебора и отказа provider; провести учебный инцидент с тестовым alert.

Критерий: дежурный получает уведомление, определяет поток по request ID и выполняет runbook; secrets не попадают в telemetry.

### 16. Подтвердить производительность и отказоустойчивость

- [ ] Создать Docker load harness с реалистичными данными и сценариями login/MFA, code exchange, refresh, UserInfo, admin lists, audit и cleanup.
- [ ] Установить и проверить throughput, p95/p99, concurrency и ресурсы на описанном стенде; провести длительный прогон с ростом служебных таблиц.
- [ ] По профилированию настроить FPM workers, OPcache, DB connections/timeouts, индексы и autovacuum; проверить hot rows counters и cleanup под нагрузкой.
- [ ] Проверить несколько app instances за балансировщиком: state, MFA replay, rotation, consent, cache, key rotation и limits должны работать без привязки к процессу.
- [ ] Провести fault injection: restart/kill app/scheduler, отказ БД/DNS/LDAP/IdP, медленный SMTP/RP, заполнение диска; проверить ограниченное время отказа и восстановление без ручной правки данных.
- [ ] Выбрать topology под SLO: single-host Compose либо HA web/app/DB. Для HA обеспечить общий maintenance state, scheduler coordination и проверенный failover.

Критерий: capacity и ограничения задокументированы, целевая нагрузка выдерживается с резервом, отказ не нарушает security invariants. Зависимости: шаги 9–11, 14–15.

## P2 — сопровождаемость и окончательная приёмка

### 17. Обновить test/tooling stack и усилить статический анализ

Основание: `composer.json` использует PHPUnit `^9.6`, PHPCS `^3.13`; PHPStan работает на level 2 с baseline.

- [ ] Выделить современный PHPUnit для quality job с действующей bugfix-поддержкой, сохранив запускаемый на PHP 7.4 PHPUnit 9.6 в матрице PHP 7.4–8.5; обновить XML/test doubles без подавления новых deprecations.
- [ ] Проверить обновление PHPCS, сохранить PSR-12; добавить регулярный отчёт direct outdated dependencies без автоматических непроверенных major upgrades.
- [ ] Сокращать PHPStan baseline, описывать Yii AR properties/array shapes и повышать уровень анализа, начиная с auth/token/provider; запретить необоснованные новые ignores.
- [ ] Приводить затрагиваемые сервисы к `ServiceResult` и явным clock/random/runtime там, где это помогает проверять гонки и временные границы.

Критерий: инструменты поддерживаются, критический код проходит усиленный анализ, baseline не скрывает новые ошибки.

### 18. Сделать coverage gate отражением рисков

Основание: coverage собирается только для Integration suite; gate 35% суммирует пять сервисов, не включает MFA, broker, LDAP, recovery и controllers; protocol scripts идут отдельно.

- [ ] Объединить unit/integration coverage; protocol scripts включить в управляемый HTTP harness с отчётом сценариев и гарантированным cleanup процессов/fixtures.
- [ ] Установить минимумы по Auth/OAuth/OIDC/MFA/Broker/Account/LDAP и HTTP authorization branches: измерить baseline, затем довести критические сервисы минимум до 80% строк с запретом регрессии.
- [ ] Для replay, RBAC/scopes, signature validation и rollback требовать матрицу отрицательных сценариев независимо от покрытия; выборочно проверить тесты mutation testing.
- [ ] Отклонять coverage report без обязательного компонента: общий процент не должен маскировать непокрытый сервис.
- [ ] Повторить concurrency tests независимыми процессами с общей БД и детерминированной синхронизацией вместо случайных sleep.

Критерий: CI обнаруживает удаление security check, отсутствие критического файла в отчёте и поломку конкуренции; coverage не подменяет behavioral tests.

### 19. Завершить пользовательские сценарии и административную безопасность

Основание: Playwright/axe smoke уже проверяет основной admin lifecycle, Chromium, desktop/mobile и часть ошибок; полной browser-матрицы MFA/recovery/consent/providers/permissions нет.

- [ ] Добавить browser flows enrollment/MFA/recovery, forgot/reset/verify email и OIDC consent; расширить проверку безопасного continue для MFA/federation. Межрепозиторный browser smoke входа/повторного SSO/выхода с sso-client включить в CI после подключения репозитория пакета.
- [ ] Проверить ограниченные permissions, устаревшую сессию, 401/403/409/429/5xx и конкурентные изменения; скрытие кнопки не считать авторизацией.
- [ ] Для provider endpoints, административных прав, ротации secrets/keys и удаления identity определить recent/step-up authentication, включая правила разрешённых machine principals.
- [ ] Проверить клавиатуру/скринридер, ошибки форм, однократный показ recovery codes/secrets и отсутствие credentials в persistent browser storage.
- [ ] Добавить Firefox/WebKit для критических cookie/redirect/MFA flows и HTTPS proxy; оценить стоимость browser matrix для CI.

Критерий: все заявленные auth/account flows доступны через UI, step-up нельзя обойти, применимые accessibility-проверки проходят.

### 20. Провести финальную security-проверку и приёмку релиза

- [ ] Зафиксировать threat model в `ARCHITECTURE.md`: browser, RP, IdP, LDAP, SMTP, proxy, DB, operators; связать угрозы с защитой и тестами.
- [ ] Провести независимый review/pentest: account takeover, bootstrap, federation, MFA bypass, CSRF/XSS, SSRF, scope/RBAC escalation, revocation races и secrets. Подтверждённые findings добавить отдельными задачами с приоритетом.
- [ ] На чистом staging развернуть подписанный кандидат по production-runbook; выполнить полный Docker quality/unit/integration/protocol/browser gate, migration fresh/upgrade/rollback, conformance, authenticated TLS smoke и restore drill.
- [ ] Проверить настройки вне репозитория: закрытые порты/metrics, secret mounts, минимальные DB roles, backup/alert delivery, protected branch, доступ операторов и ротацию.
- [ ] Допустить релиз при закрытых P0/P1, пройденных применимых проверках шагов 17–19, устранённых critical/high findings и согласованных остаточных рисках с владельцем/сроком. Зафиксировать digest, результаты, ответственных и окно наблюдения.

Критерий: production-ready подтверждён для конкретного артефакта и окружения проверками, восстановлением и ответственными за эксплуатацию.

## Явно отложенные расширения

Не блокируют базовый single-tenant релиз; включать только по отдельному требованию с обновлением threat model и контракта:

- [ ] WebAuthn/passkeys и phishing-resistant факторы поверх проверенного MFA lifecycle.
- [ ] SCIM и плановая LDAP-синхронизация для отзыва доступа без следующего входа. Если необходим немедленный отзыв из каталога, перенести требование в P1 до выпуска.
- [ ] PAR/JAR/JARM, DPoP/mTLS и `private_key_jwt` для клиентов с повышенными требованиями; FAPI-совместимость требует отдельного профиля и conformance.
- [ ] SAML, дополнительные типы providers, динамическая регистрация клиентов и multi-tenancy — отдельные архитектурные решения.

## Нормативные источники для выполнения задач

Применимые требования проверять по [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), включая ID Token validation и authentication context, и [OAuth 2.0 Security BCP — RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), включая защиту authorization code и redirect flows. Версию PHPUnit выбирать по [официальной таблице поддержки](https://phpunit.de/supported-versions.html). Источники дополняют контракт PHP-приложения; новые возможности явно отражать в его документации.
