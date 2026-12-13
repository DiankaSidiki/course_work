# Этап 3. Реализация механизмов информационной безопасности (KidCare Clinic)

* **Исполнитель:** Сидики Дианка, группа ИБ-52
* **Год разработки:** 2026
* **Назначение документа:** техническое описание криптографических, программных и архитектурных механизмов защиты информации, реализованных в ИС «Детская поликлиника».

---

## 1. Шифрование ПДн несовершеннолетних алгоритмом Fernet

Для защиты персональных данных детей и их законных представителей при утечке дампа БД или несанкционированном доступе к PostgreSQL применяется симметричное аутентифицированное шифрование **Fernet** (`AES-128-CBC` + `HMAC-SHA256` из библиотеки `cryptography==50.0.2`).

* **Реализация в `encryption.py`:**
  * Инициализация объекта `fernet = Fernet(_raw_key)` на базе ключа `Config.ENCRYPTION_KEY`.
  * `encrypt_data(data)` — кодирует строку в UTF-8 и возвращает Fernet-токен (`gAAAAAB...`).
  * `decrypt_data(data)` — расшифровывает токен; при повреждении или подмене шифротекста перехватывает `InvalidToken` и возвращает `[Ошибка расшифрования]`.
* **Прозрачная интеграция в `models.py`:**
  * Приватные столбцы БД (`_full_name`, `_birth_date`, `_birth_certificate`, `_oms_policy`, `_snils`, `_home_address`, `_allergies_notes` в `ChildProfile`; `_address`, `_symptoms`, `_doctor_conclusion` в `HomeVisitRequest`; `_batch_number`, `_reaction_notes` в `VaccinationRecord`; `_full_name`, `_phone`, `_passport_data` в `User`) обёрнуты в Python-свойства `@property` и `@setter`.
  * Дополнительно в `encryption.py` реализованы функции обезличивания для ограниченных представлений: `mask_phone()`, `mask_document()` и `mask_child_initials()`.

---

## 2. Обезличивание данных на публичном табло электронной очереди

На маршруте `/queue` (`queue_board()` в `app.py`), доступном неавторизованным пользователям (`guest`), реализован принцип минимизации раскрытия ПДн несовершеннолетних:

* В публичный список `active_tickets` выводятся только обезличенный номер талона (`ticket_code`, например `П-0001`), кабинет (`cabinet`), приоритет и статус.
* ФИО ребёнка, дата его рождения и причина обращения на общем табло **не отображаются**.

---

## 3. Электронная цифровая подпись (HMAC-SHA256) прививочного сертификата

Записи таблицы `vaccination_records` защищены от несанкционированной подделки (модификации в БД, подмены статуса вакцинации или добавления фиктивной прививки) с помощью **HMAC-SHA256**.

* **Формирование подписываемой строки (`VaccinationRecord.build_signature_payload()`):**
  ```python
  f"{self.child_id}|{self.doctor_id or 0}|{self.vaccine_name}|{self.dose_number}|{adm}|{self.status}"
  ```
* **Подписание и проверка:**
  * `sign_record()` вычисляет 64-символьный hex-дайджест через `compute_hmac_signature()` с секретным ключом `Config.HMAC_INTEGRITY_KEY` и сохраняет его в столбец `signature`.
  * `verify_signature()` вызывает `verify_hmac_signature()`, использующую стойкое к атакам по времени сравнение `hmac.compare_digest(expected, signature)`.
* **Точки контроля целостности:**
  * Автоматическая проверка каждой записи при открытии карты ребёнка `/children/<int:child_id>`.
  * Массовая проверка последних 300 записей при открытии `/admin` и по кнопке `POST /admin/verify-certificates` (при выявлении расхождений фиксируется событие `HMAC_TAMPER_DETECTED` в `AuditLog`).

---

## 4. Защита от IDOR и строгое разграничение доступа (RBAC)

* **Предотвращение IDOR (`Insecure Direct Object Reference`):**
  * Централизованная функция `verify_child_access(child, action_label)` в `app.py` проверяет принадлежность карты ребёнка:
    * Если `current_user.role == 'client'` и `child.parent_id != current_user.id`, фиксируется событие `IDOR_ATTEMPT` в `AuditLog` и возвращается `abort(403)`.
    * Если доступ запрашивает врач (`worker`), администратор (`admin`) или главврач (`owner`), обращение к ПДн ребёнка обязательно протоколируется событием `MINOR_PII_ACCESS`.
  * Аналогичные проверки `child.parent_id != current_user.id` и `ticket.parent_id != current_user.id` действуют в `take_ticket()`, `cancel_ticket()` и `home_visits()`, а в `doctor_update_ticket()` врач может изменять статус только своих талонов (`ticket.doctor_id != current_user.id` → `403`).
* **Иерархия RBAC и парольная политика:**
  * Пароли хешируются функцией `generate_password_hash(password, method='pbkdf2:sha256')`.
  * В `User` реализованы методы иерархической проверки: `can_manage_user()`, `can_delete_user()`, `can_logout_user()`, не позволяющие `admin` управлять другим `admin` или `owner`.
  * Право смены ролей (`/admin/users/<id>/change_role`) принадлежит исключительно `owner`.
  * Право внесения и подписи прививок (`/children/<id>` POST) ограничено ролями `worker` и `owner`; попытка других ролей логируется как `UNAUTHORIZED_VACCINATION_WRITE` и пресекается `403`.

---

## 5. Контроль 5-минутных сессий (`UserSession`) и принудительный отзыв

* При входе пользователей с ролями `client`, `worker` и `admin` генерируется криптостойкий токен `secrets.token_urlsafe(32)` и записывается в таблицу `user_sessions` со сроком действия `expires_at = now + timedelta(seconds=300)` (`Config.SESSION_TOKEN_TTL_SECONDS = 300`).
* В обработчике `@app.before_request def validate_session()` на каждый защищённый запрос проверяется наличие токена в `session['auth_token']`, активность флага `is_active` и неистечение `expires_at` (`user_sess.is_expired()`).
* При истечении 300 секунд запись помечается `is_active = False`, в `AuditLog` пишется `SESSION_EXPIRED`, а пользователь принудительно разлогинивается (`logout_user()`).
* Администратор и главврач могут мгновенно завершить активную сессию из `/admin` через `/admin/sessions/<session_id>/revoke` (`SESSION_REVOKED`) или `/admin/users/<user_id>/logout` (`FORCE_LOGOUT`).
* При смене пароля пользователю из админ-панели (`/admin/users/<id>/change_password`) все его активные сессии автоматически деактивируются.
* Контекстный процессор `inject_session_info()` передаёт остаток времени `remaining_str` для отображения таймера в интерфейсе. Для роли `owner` проверка 5-минутного токена не применяется.

---

## 6. Защита от XSS, CSRF и SQL-инъекций

* **Защита от XSS:**
  * Функция `clean_text()` в `app.py` очищает любой пользовательский ввод через `bleach.clean(str(text), tags=[], strip=True).strip()`, полностью вырезая HTML/JS-теги (`<script>`, `onerror` и т.п.).
  * Санитизация применяется при регистрации (`register`), обновлении профиля (`profile`), создании карты ребёнка (`children_list`), записи причины визита (`take_ticket`), внесении прививки (`child_card`), оформлении и закрытии вызова на дом (`home_visits`, `update_home_visit`) и публикации отзыва о враче (`doctor_reviews`).
  * В `config.py` установлены безопасные флаги cookie: `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = 'Lax'`.
* **Защита от CSRF:**
  * Включён глобальный модуль `csrf = CSRFProtect()` (`extensions.py`), защищающий все POST-формы приложения (`WTF_CSRF_TIME_LIMIT = 3600`).
* **Защита от SQL-инъекций:**
  * Все запросы к PostgreSQL выполняются исключительно через параметризованный ORM SQLAlchemy (`filter`, `filter_by`, `ilike`), без конкатенации сырых SQL-строк.

---

## 7. Неизменяемый журнал аудита (`AuditLog` с Hash Chaining)

Таблица `audit_logs` защищена от скрытой модификации или удаления записей с помощью цепочки криптографических хешей SHA-256:

* **Алгоритм связывания (`AuditLog.compute_hash`):**
  ```text
  curr_hash = SHA256(prev_hash | user_id | action | details | ip_address | timestamp)
  ```
  Для первой записи `prev_hash = '0' * 64`; для каждой последующей `prev_hash` равен `curr_hash` предыдущей записи.
* **Потокобезопасность:** запись выполняется методом `AuditLog.log_event()` под блокировкой `threading.Lock()` (`_audit_lock`) в отдельной сессии `Session(db.engine)`, что исключает ветвление цепочки при параллельных запросах и сохраняет аудит даже при откате основной транзакции.
* **Верификация (`AuditLog.verify_chain()`):** последовательно сверяет `row.prev_hash == expected_prev` и пересчитывает `curr_hash` для всей таблицы. Проверка доступна в `/admin` и по маршруту `POST /admin/verify-audit`.

---

## 8. Ограничение частоты запросов (Rate Limiting) и защита от Race Condition

* **Rate Limiting (`check_rate_limit(action_key, min_interval_sec=5)`):**
  * Предотвращает спам-атаки и автоматический флуд формами в рамках сессии с интервалом 5 секунд:
    * `queue_ticket` в `take_ticket()` → логирует `RATE_LIMIT_QUEUE`;
    * `home_visit` в `home_visits()` → логирует `RATE_LIMIT_HOME_VISIT`;
    * `review` в `doctor_reviews()` → отклоняет повторный отзыв.
* **Защита от Race Condition (`with_for_update()`):**
  * В `take_ticket()` расчёт порядкового номера нового талона за выбранную дату (`QueueTicket`) выполняется с блокировкой строк `SELECT ... FOR UPDATE`:
    ```python
    last_ticket = (
        db.session.query(QueueTicket)
        .filter_by(queue_date=form.queue_date.data)
        .with_for_update()
        .order_by(QueueTicket.id.desc())
        .first()
    )
    ```
  * Это гарантирует последовательную генерацию номеров талонов при одновременных конкурентных запросах в PostgreSQL.
