from datetime import date, datetime, timezone
import hashlib
import threading
from flask_login import UserMixin
from sqlalchemy.orm import Session
from werkzeug.security import generate_password_hash, check_password_hash
from extensions import db
from encryption import (
    encrypt_data,
    decrypt_data,
    compute_hmac_signature,
    verify_hmac_signature,
    mask_phone,
    mask_document,
    mask_child_initials,
)


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Матрица 5 ролей RBAC (включая неавторизованного пользователя guest):
# guest  — неавторизованный посетитель (просмотр главной, списка врачей, обезличенного табло очереди)
# client — родитель / законный представитель ребёнка
# worker — врач-педиатр / медработник
# admin  — администратор поликлиники
# owner  — главный врач / владелец системы
VALID_ROLES = ('guest', 'client', 'worker', 'admin', 'owner')
ASSIGNABLE_ROLES = ('client', 'worker', 'admin', 'owner')


class User(UserMixin, db.Model):
    """
    Учетная запись пользователя ИС «Детская поликлиника KidCare».
    Персональные данные (ФИО, телефон, паспорт законного представителя) шифруются Fernet.
    """
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='client', index=True)

    _full_name = db.Column('full_name', db.String(512))
    _phone = db.Column('phone', db.String(256))
    _passport_data = db.Column('passport_data', db.String(512))

    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    @property
    def full_name(self):
        return decrypt_data(self._full_name) or self.email

    @full_name.setter
    def full_name(self, value):
        self._full_name = encrypt_data(value)

    @property
    def phone(self):
        return decrypt_data(self._phone)

    @phone.setter
    def phone(self, value):
        self._phone = encrypt_data(value)

    @property
    def masked_phone(self):
        return mask_phone(self.phone)

    @property
    def passport_data(self):
        return decrypt_data(self._passport_data)

    @passport_data.setter
    def passport_data(self, value):
        self._passport_data = encrypt_data(value)

    @property
    def masked_passport(self):
        return mask_document(self.passport_data)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256')

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role in ('admin', 'owner')

    @property
    def is_owner(self):
        return self.role == 'owner'

    @property
    def role_label(self):
        labels = {
            'guest': 'Гость',
            'client': 'Родитель',
            'worker': 'Врач',
            'admin': 'Администратор',
            'owner': 'Главврач (Owner)',
        }
        return labels.get(self.role, self.role)

    def can_manage_user(self, target_user) -> bool:
        """
        Иерархия смены пароля:
        - owner: любому пользователю.
        - admin: себе и обычным пользователям (client, worker), но НЕ другим admin/owner.
        """
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False

    def can_delete_user(self, target_user) -> bool:
        """
        Иерархия удаления учетной записи:
        - owner: любых пользователей и админов, кроме самого себя.
        - admin: только client и worker.
        """
        if self.role == 'owner':
            return target_user.id != self.id
        if self.role == 'admin':
            if target_user.id == self.id:
                return False
            return target_user.role not in ('admin', 'owner')
        return False

    def can_logout_user(self, target_user) -> bool:
        """
        Иерархия принудительного завершения сессии:
        - owner: любого пользователя.
        - admin: себя, client и worker, но НЕ других admin/owner.
        """
        if self.role == 'owner':
            return True
        if self.role == 'admin':
            if target_user.id == self.id:
                return True
            return target_user.role not in ('admin', 'owner')
        return False


class DoctorProfile(db.Model):
    """Профиль врача детской поликлиники."""
    __tablename__ = 'doctor_profiles'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), unique=True, nullable=False)
    specialty = db.Column(db.String(120), nullable=False)
    cabinet = db.Column(db.String(30), nullable=False, default='Каб. 101')
    schedule_info = db.Column(db.String(120), nullable=False, default='Пн–Пт 08:00–16:00')
    experience_years = db.Column(db.Integer, nullable=False, default=5)
    accepts_home_visits = db.Column(db.Boolean, nullable=False, default=True)
    bio = db.Column(db.Text)

    user = db.relationship('User', backref=db.backref('doctor_profile', uselist=False, cascade='all, delete-orphan'))


class ChildProfile(db.Model):
    """
    Карта несовершеннолетнего пациента.
    Повышенная защита ПДн детей (152-ФЗ): ФИО, дата рождения, свидетельство о рождении,
    полис ОМС, СНИЛС, адрес проживания и аллергоанамнез шифруются Fernet.
    """
    __tablename__ = 'child_profiles'

    id = db.Column(db.Integer, primary_key=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    birth_year = db.Column(db.Integer, nullable=False, default=2020)
    blood_group = db.Column(db.String(16), nullable=False, default='O(I) Rh+')
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    _full_name = db.Column('full_name', db.String(512), nullable=False)
    _birth_date = db.Column('birth_date', db.String(256), nullable=False)
    _birth_certificate = db.Column('birth_certificate', db.String(512))
    _oms_policy = db.Column('oms_policy', db.String(512))
    _snils = db.Column('snils', db.String(512))
    _home_address = db.Column('home_address', db.String(512))
    _allergies_notes = db.Column('allergies_notes', db.Text)

    parent = db.relationship('User', backref=db.backref('children', cascade='all, delete-orphan', lazy='dynamic'))

    @property
    def full_name(self):
        return decrypt_data(self._full_name) or f'Пациент #{self.id}'

    @full_name.setter
    def full_name(self, value):
        self._full_name = encrypt_data(value) or ''

    @property
    def initials(self):
        return mask_child_initials(self.full_name)

    @property
    def birth_date(self):
        return decrypt_data(self._birth_date)

    @birth_date.setter
    def birth_date(self, value):
        self._birth_date = encrypt_data(value) or ''

    @property
    def birth_certificate(self):
        return decrypt_data(self._birth_certificate)

    @birth_certificate.setter
    def birth_certificate(self, value):
        self._birth_certificate = encrypt_data(value)

    @property
    def masked_birth_certificate(self):
        return mask_document(self.birth_certificate)

    @property
    def oms_policy(self):
        return decrypt_data(self._oms_policy)

    @oms_policy.setter
    def oms_policy(self, value):
        self._oms_policy = encrypt_data(value)

    @property
    def masked_oms(self):
        return mask_document(self.oms_policy)

    @property
    def snils(self):
        return decrypt_data(self._snils)

    @snils.setter
    def snils(self, value):
        self._snils = encrypt_data(value)

    @property
    def masked_snils(self):
        return mask_document(self.snils)

    @property
    def home_address(self):
        return decrypt_data(self._home_address)

    @home_address.setter
    def home_address(self, value):
        self._home_address = encrypt_data(value)

    @property
    def allergies_notes(self):
        return decrypt_data(self._allergies_notes)

    @allergies_notes.setter
    def allergies_notes(self, value):
        self._allergies_notes = encrypt_data(value)

    @property
    def age_years(self):
        return max(0, 2026 - int(self.birth_year or 2026))


class QueueTicket(db.Model):
    """
    Талон электронной очереди.
    На общем табло отображаются только обезличенные номера талонов (без ФИО ребёнка).
    """
    __tablename__ = 'queue_tickets'

    id = db.Column(db.Integer, primary_key=True)
    ticket_code = db.Column(db.String(24), nullable=False, index=True)
    queue_date = db.Column(db.Date, nullable=False, default=lambda: date(2026, 5, 15), index=True)
    cabinet = db.Column(db.String(30), nullable=False)
    child_id = db.Column(db.Integer, db.ForeignKey('child_profiles.id', ondelete='CASCADE'), nullable=False, index=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    visit_reason = db.Column(db.String(250), nullable=False)
    priority = db.Column(db.String(20), nullable=False, default='normal')  # normal / infant / urgent
    status = db.Column(db.String(20), nullable=False, default='waiting', index=True)  # waiting / called / in_progress / completed / cancelled
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    called_at = db.Column(db.DateTime, nullable=True)

    child = db.relationship('ChildProfile', backref=db.backref('queue_tickets', cascade='all, delete-orphan'))
    parent = db.relationship('User', foreign_keys=[parent_id])
    doctor = db.relationship('User', foreign_keys=[doctor_id])


class VaccinationRecord(db.Model):
    """
    Запись электронного прививочного сертификата несовершеннолетнего.
    Защищена ЭЦП (HMAC-SHA256) от подделки и несанкционированной модификации в БД.
    Серия вакцины и медицинские примечания шифруются алгоритмом Fernet.
    """
    __tablename__ = 'vaccination_records'

    id = db.Column(db.Integer, primary_key=True)
    child_id = db.Column(db.Integer, db.ForeignKey('child_profiles.id', ondelete='CASCADE'), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    vaccine_name = db.Column(db.String(150), nullable=False)
    dose_number = db.Column(db.String(30), nullable=False)
    administered_at = db.Column(db.Date, nullable=False, index=True)
    next_due_at = db.Column(db.Date, nullable=True)
    status = db.Column(db.String(30), nullable=False, default='completed')  # completed / planned / medical_exemption

    _batch_number = db.Column('batch_number', db.String(256))
    _reaction_notes = db.Column('reaction_notes', db.Text)
    signature = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    child = db.relationship('ChildProfile', backref=db.backref('vaccinations', cascade='all, delete-orphan', order_by='VaccinationRecord.administered_at.desc()'))
    doctor = db.relationship('User', foreign_keys=[doctor_id])

    @property
    def batch_number(self):
        return decrypt_data(self._batch_number)

    @batch_number.setter
    def batch_number(self, value):
        self._batch_number = encrypt_data(value)

    @property
    def reaction_notes(self):
        return decrypt_data(self._reaction_notes)

    @reaction_notes.setter
    def reaction_notes(self, value):
        self._reaction_notes = encrypt_data(value)

    def build_signature_payload(self) -> str:
        adm = self.administered_at.isoformat() if self.administered_at else ''
        return f"{self.child_id}|{self.doctor_id or 0}|{self.vaccine_name}|{self.dose_number}|{adm}|{self.status}"

    def sign_record(self):
        self.signature = compute_hmac_signature(self.build_signature_payload())

    def verify_signature(self) -> bool:
        return verify_hmac_signature(self.build_signature_payload(), self.signature)


class HomeVisitRequest(db.Model):
    """
    Заявка на вызов врача на дом.
    Адрес проживания несовершеннолетнего, симптомы и осмотр врача шифруются Fernet.
    """
    __tablename__ = 'home_visit_requests'

    id = db.Column(db.Integer, primary_key=True)
    child_id = db.Column(db.Integer, db.ForeignKey('child_profiles.id', ondelete='CASCADE'), nullable=False, index=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)

    requested_date = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    preferred_window = db.Column(db.String(40), nullable=False, default='09:00–13:00')
    urgency = db.Column(db.String(20), nullable=False, default='routine')  # routine / urgent
    status = db.Column(db.String(20), nullable=False, default='pending', index=True)  # pending / assigned / on_the_way / completed / cancelled

    _address = db.Column('address', db.String(512), nullable=False)
    _symptoms = db.Column('symptoms', db.Text, nullable=False)
    _doctor_conclusion = db.Column('doctor_conclusion', db.Text)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    child = db.relationship('ChildProfile', backref=db.backref('home_visits', cascade='all, delete-orphan'))
    parent = db.relationship('User', foreign_keys=[parent_id])
    doctor = db.relationship('User', foreign_keys=[doctor_id])

    @property
    def address(self):
        return decrypt_data(self._address)

    @address.setter
    def address(self, value):
        self._address = encrypt_data(value) or ''

    @property
    def symptoms(self):
        return decrypt_data(self._symptoms)

    @symptoms.setter
    def symptoms(self, value):
        self._symptoms = encrypt_data(value) or ''

    @property
    def doctor_conclusion(self):
        return decrypt_data(self._doctor_conclusion)

    @doctor_conclusion.setter
    def doctor_conclusion(self, value):
        self._doctor_conclusion = encrypt_data(value)


class DoctorReview(db.Model):
    """Отзывы родителей о врачах (текст проходит очистку через bleach.clean)."""
    __tablename__ = 'doctor_reviews'

    id = db.Column(db.Integer, primary_key=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    rating = db.Column(db.Integer, nullable=False)
    comment = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    doctor = db.relationship('User', foreign_keys=[doctor_id])
    parent = db.relationship('User', foreign_keys=[parent_id])


class UserSession(db.Model):
    """Сессионный токен на 5 минут (300 секунд), контролируемый в PostgreSQL."""
    __tablename__ = 'user_sessions'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    token = db.Column(db.String(128), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))

    user = db.relationship('User', backref=db.backref('sessions', cascade='all, delete-orphan', lazy='dynamic'))

    def is_expired(self) -> bool:
        return utc_now() > self.expires_at

    @property
    def remaining_seconds(self) -> int:
        rem = (self.expires_at - utc_now()).total_seconds()
        return max(0, int(rem))

    @property
    def remaining_str(self) -> str:
        if not self.is_active:
            return 'Отозвана'
        rem = self.remaining_seconds
        if rem <= 0:
            return 'Истекла'
        mins = int(rem // 60)
        secs = int(rem % 60)
        return f"{mins} мин {secs:02d} сек"


_audit_lock = threading.Lock()


class AuditLog(db.Model):
    """
    Неизменяемый журнал аудита безопасности с цепочкой хешей (Hash Chaining).
    curr_hash = SHA256(prev_hash|user_id|action|details|ip_address|timestamp).
    """
    __tablename__ = 'audit_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True, index=True)
    action = db.Column(db.String(80), nullable=False, index=True)
    details = db.Column(db.Text, nullable=False)
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))
    prev_hash = db.Column(db.String(64), nullable=False)
    curr_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    user = db.relationship('User')

    @staticmethod
    def compute_hash(prev_hash: str, user_id, action: str, details: str, ip_address: str, ts_iso: str) -> str:
        payload = f"{prev_hash}|{user_id or 0}|{action}|{details}|{ip_address or ''}|{ts_iso}"
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @classmethod
    def log_event(cls, user_id, action: str, details: str, ip_address: str = None, user_agent: str = None):
        """Потокобезопасная запись события безопасности с цепочкой хешей."""
        with _audit_lock:
            with Session(db.engine) as audit_sess:
                last = audit_sess.query(cls).order_by(cls.id.desc()).first()
                prev_hash = last.curr_hash if last else '0' * 64
                now = utc_now()
                ts_iso = now.isoformat(timespec='microseconds')
                curr_hash = cls.compute_hash(prev_hash, user_id, action, details, ip_address, ts_iso)
                entry = cls(
                    user_id=user_id,
                    action=action,
                    details=details,
                    ip_address=ip_address,
                    user_agent=user_agent[:255] if user_agent else None,
                    prev_hash=prev_hash,
                    curr_hash=curr_hash,
                    created_at=now,
                )
                audit_sess.add(entry)
                audit_sess.commit()
                return entry

    @classmethod
    def verify_chain(cls) -> tuple[bool, int, str]:
        """Проверяет целостность всей цепочки хешей журнала аудита."""
        rows = cls.query.order_by(cls.id.asc()).all()
        expected_prev = '0' * 64
        for row in rows:
            if row.prev_hash != expected_prev:
                return False, row.id, f"Нарушена связь prev_hash на записи #{row.id}"
            ts_iso = row.created_at.isoformat(timespec='microseconds')
            recalc = cls.compute_hash(row.prev_hash, row.user_id, row.action, row.details, row.ip_address, ts_iso)
            if row.curr_hash != recalc:
                return False, row.id, f"Обнаружена модификация содержимого в записи #{row.id}"
            expected_prev = row.curr_hash
        return True, len(rows), f"Целостность подтверждена ({len(rows)} записей)"
