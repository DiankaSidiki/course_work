# Этап 1. Проектирование защищённой ИС «Детская поликлиника» (KidCare Clinic)

* **Исполнитель:** Сидики Дианка, группа ИБ-52
* **Год разработки:** 2026
* **Назначение документа:** описание архитектуры веб-приложения, ролевой модели доступа (RBAC), реляционной схемы базы данных PostgreSQL и перечня конфиденциальных полей, подлежащих криптографической защите.

---

## 1. Общая архитектура системы

Информационная система **KidCare Clinic** построена по классической клиент-серверной архитектуре MVC/MVT на базе фреймворка **Flask 3.1.3** и СУБД **PostgreSQL** (с резервным переключением на локальную SQLite в `config.py` при отсутствии доступного PostgreSQL-сервера).

### Модульная декомпозиция

| Модуль | Назначение | Ключевые компоненты |
| :--- | :--- | :--- |
| `app.py` | Контроллер приложения, маршрутизация, проверка доступа | Обработчик `@app.before_request` (`validate_session`), `verify_child_access`, `clean_text`, `check_rate_limit`, маршруты публичные, пациентские, врачебные и административные |
| `models.py` | Слой данных (ORM SQLAlchemy), бизнес-логика и криптообёртки моделей | 9 моделей таблиц БД, свойства `@property` с прозрачным шифрованием Fernet, методы ЭЦП HMAC-SHA256 (`VaccinationRecord`), цепочка хешей (`AuditLog`), матрица RBAC в `User` |
| `encryption.py` | Криптографическое ядро и обезличивание | `encrypt_data`, `decrypt_data` (Fernet), `compute_hmac_signature`, `verify_hmac_signature` (HMAC-SHA256), `mask_phone`, `mask_document`, `mask_child_initials` |
| `forms.py` | Валидация пользовательского ввода и защита от CSRF | 13 классов `FlaskForm` (`RegisterForm`, `LoginForm`, `ChildProfileForm`, `QueueTicketForm`, `VaccinationForm`, `HomeVisitForm`, `DoctorVisitUpdateForm`, `ReviewForm` и др.) |
| `config.py` | Конфигурация приложения и параметров ИБ | `SECRET_KEY`, `ENCRYPTION_KEY`, `HMAC_INTEGRITY_KEY`, `SESSION_TOKEN_TTL_SECONDS = 300`, `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = 'Lax'` |
| `extensions.py` | Инициализация расширений Flask | `db = SQLAlchemy()`, `csrf = CSRFProtect()` |
| `seed_db.py` | Инициализация и наполнение БД | Генерация 5900+ записей за 2026 год (`Faker('ru_RU')`) |

### Потоки данных при обработке ПДн несовершеннолетних

```text
[Браузер] ──(HTTPS/HTTP + CSRF)──▶ [Flask / WTForms]
                                        │
                                        ├─▶ clean_text() (bleach.clean — удаление XSS)
                                        ├─▶ verify_child_access() / RBAC (защита от IDOR)
                                        ├─▶ encrypt_data() (Fernet AES-128-CBC + HMAC-SHA256)
                                        ▼
                                 [PostgreSQL (9 таблиц)]
```

---

## 2. Матрица разграничения доступа RBAC (5 ролей)

В файле `models.py` определены пять ролей: `VALID_ROLES = ('guest', 'client', 'worker', 'admin', 'owner')` (назначаемые учётным записям роли: `ASSIGNABLE_ROLES = ('client', 'worker', 'admin', 'owner')`).

| Роль | Обозначение в коде | Основные полномочия и ограничения |
| :--- | :--- | :--- |
| **Гость** | `guest` | Неавторизованный посетитель. Просмотр главной страницы (`/`), каталога врачей (`/doctors`), чтение отзывов (`/doctors/<id>/reviews`) и просмотр обезличенного табло электронной очереди (`/queue` — без ФИО детей). Доступ к любым картам, вызовам и администрированию закрыт (`@login_required`). |
| **Родитель (Законный представитель)** | `client` | Регистрация и авторизация с 5-минутным токеном `UserSession`. Управление собственным профилем (`/profile`), добавление и просмотр карт **только своих** детей (`/children`, `/children/<id>`), получение талона очереди (`/queue/take`), отмена своего талона, вызов врача на дом (`/home-visits`), публикация отзывов о врачах. Попытка доступа к чужому `child_id` возвращает `403 Forbidden` и фиксируется как `IDOR_ATTEMPT`. |
| **Врач-педиатр** | `worker` | Авторизация с 5-минутным токеном. Работа в кабинете врача (`/doctor/workspace`), изменение статуса талонов своих пациентов (`/queue/<id>/status`), обновление статуса и заключения по вызовам на дом (`/home-visits/<id>/update`), просмотр карт детей и внесение записей о вакцинации с подписью ЭЦП HMAC-SHA256 (`/children/<id>`). Каждый доступ к карте ребёнка логируется как `MINOR_PII_ACCESS`. |
| **Администратор поликлиники** | `admin` | Авторизация с 5-минутным токеном. Полный доступ к очереди, картам, вызовам (без права подписывать прививки), управление отзывами (`/admin/reviews/<id>/delete`), просмотр `AuditLog`, запуск проверки целостности `AuditLog` (`/admin/verify-audit`) и ЭЦП прививок (`/admin/verify-certificates`), отзыв сессий и сброс паролей/удаление **только** для `client` и `worker` (а смена собственного пароля — допустима через `can_manage_user`). Не может менять роли и воздействовать на других `admin` или `owner`. |
| **Главврач (Владелец системы)** | `owner` | Высший уровень привилегий. Исключён из 5-минутного ограничения токена `UserSession`. Обладает правами врача и администратора, единственная роль, имеющая право менять роли пользователей (`/admin/users/<id>/change_role`), сбрасывать пароли, завершать сессии и удалять любые учётные записи (кроме удаления самого себя — `can_delete_user`). |

---

## 3. Схема базы данных PostgreSQL

База данных состоит из **9 реляционных таблиц**, описанных в `models.py`:

| № | Таблица (`__tablename__`) | Модель SQLAlchemy | Назначение и ключевые связи (FK) |
| :-: | :--- | :--- | :--- |
| 1 | `users` | `User` | Учётные записи пользователей (`email`, `password_hash`, `role`, зашифрованные `full_name`, `phone`, `passport_data`). |
| 2 | `doctor_profiles` | `DoctorProfile` | Профессиональные профили врачей (`user_id` → `users.id` ON DELETE CASCADE, `specialty`, `cabinet`, `schedule_info`, `experience_years`, `accepts_home_visits`, `bio`). |
| 3 | `child_profiles` | `ChildProfile` | Карты несовершеннолетних пациентов (`parent_id` → `users.id` ON DELETE CASCADE, `birth_year`, `blood_group` и 7 зашифрованных полей ПДн). |
| 4 | `queue_tickets` | `QueueTicket` | Талоны электронной очереди (`child_id` → `child_profiles.id`, `parent_id` → `users.id`, `doctor_id` → `users.id`, `ticket_code`, `queue_date`, `cabinet`, `visit_reason`, `priority`, `status`, `called_at`). |
| 5 | `vaccination_records` | `VaccinationRecord` | Электронный прививочный сертификат (`child_id` → `child_profiles.id`, `doctor_id` → `users.id` ON DELETE SET NULL, `vaccine_name`, `dose_number`, `administered_at`, `next_due_at`, `status`, шифруемые `batch_number` и `reaction_notes`, поле ЭЦП `signature`). |
| 6 | `home_visit_requests` | `HomeVisitRequest` | Заявки на вызов врача на дом (`child_id` → `child_profiles.id`, `parent_id` → `users.id`, `doctor_id` → `users.id` ON DELETE SET NULL, `requested_date`, `preferred_window`, `urgency`, `status`, шифруемые `address`, `symptoms`, `doctor_conclusion`). |
| 7 | `doctor_reviews` | `DoctorReview` | Отзывы родителей о врачах (`doctor_id` → `users.id`, `parent_id` → `users.id`, `rating`, очищенный `comment`). |
| 8 | `user_sessions` | `UserSession` | Контроль 5-минутных сессионных токенов (`user_id` → `users.id`, `token`, `created_at`, `expires_at`, `is_active`, `ip_address`, `user_agent`). |
| 9 | `audit_logs` | `AuditLog` | Неизменяемый журнал аудита безопасности (`user_id` → `users.id` ON DELETE SET NULL, `action`, `details`, `ip_address`, `user_agent`, `prev_hash`, `curr_hash`, `created_at`). |

### Концептуальная схема связей

```text
users (1) ──< child_profiles (N) ──< queue_tickets (N)
  │                   │
  │ (1:1 worker)      ├──< vaccination_records (N)  [ЭЦП HMAC-SHA256]
  ▼                   │
doctor_profiles       └──< home_visit_requests (N)  [Fernet: address, symptoms, conclusion]

users (1) ──< user_sessions (N)  [TTL = 300 сек]
users (1) ──< audit_logs (N)     [Hash Chaining: prev_hash -> curr_hash]
users (1) ──< doctor_reviews (N) [bleach.clean]
```

---

## 4. Перечень полей ПДн под шифрованием Fernet

Для выполнения требований защиты персональных данных (включая повышенную защиту ПДн несовершеннолетних) все критичные атрибуты хранятся в столбцах БД в виде токенов **Fernet** (`AES-128-CBC` + `HMAC-SHA256`), а доступ из кода осуществляется через свойства `@property` / `@setter`:

| Таблица | Столбец в БД | Свойство в модели | Категория данных |
| :--- | :--- | :--- | :--- |
| `child_profiles` | `full_name` | `ChildProfile.full_name` | ФИО несовершеннолетнего пациента |
| `child_profiles` | `birth_date` | `ChildProfile.birth_date` | Точная дата рождения ребёнка |
| `child_profiles` | `birth_certificate` | `ChildProfile.birth_certificate` | Серия и номер свидетельства о рождении |
| `child_profiles` | `oms_policy` | `ChildProfile.oms_policy` | Номер полиса ОМС несовершеннолетнего |
| `child_profiles` | `snils` | `ChildProfile.snils` | СНИЛС несовершеннолетнего |
| `child_profiles` | `home_address` | `ChildProfile.home_address` | Адрес проживания ребёнка |
| `child_profiles` | `allergies_notes` | `ChildProfile.allergies_notes` | Аллергоанамнез и медицинские особенности |
| `home_visit_requests` | `address` | `HomeVisitRequest.address` | Адрес выезда врача на дом к ребёнку |
| `home_visit_requests` | `symptoms` | `HomeVisitRequest.symptoms` | Жалобы и симптомы несовершеннолетнего |
| `home_visit_requests` | `doctor_conclusion` | `HomeVisitRequest.doctor_conclusion` | Заключение врача по итогам осмотра |
| `vaccination_records` | `batch_number` | `VaccinationRecord.batch_number` | Серия / номер партии вакцины |
| `vaccination_records` | `reaction_notes` | `VaccinationRecord.reaction_notes` | Поствакцинальная реакция и примечания |
| `users` | `full_name` | `User.full_name` | ФИО родителя, врача или сотрудника |
| `users` | `phone` | `User.phone` | Контактный номер телефона |
| `users` | `passport_data` | `User.passport_data` | Паспортные данные законного представителя |
