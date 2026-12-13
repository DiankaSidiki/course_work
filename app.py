import secrets
import time
from datetime import date, datetime, timedelta, timezone

import bleach
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask_login import LoginManager, current_user, login_required, login_user, logout_user

from config import Config
from extensions import csrf, db
from forms import (
    ChildProfileForm,
    DoctorSearchForm,
    DoctorVisitUpdateForm,
    HomeVisitForm,
    LoginForm,
    QueueTicketForm,
    RegisterForm,
    ReviewForm,
    UserChangePasswordForm,
    UserProfileForm,
    VaccinationForm,
)
from models import (
    ASSIGNABLE_ROLES,
    AuditLog,
    ChildProfile,
    DoctorProfile,
    DoctorReview,
    HomeVisitRequest,
    QueueTicket,
    User,
    UserSession,
    VaccinationRecord,
    utc_now,
)

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
csrf.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def client_ip():
    return request.headers.get('X-Forwarded-For', request.remote_addr)


def client_ua():
    return request.user_agent.string[:255] if request.user_agent else None


def clean_text(text: str) -> str:
    """XSS-санитизация пользовательского ввода (bleach)."""
    if not text:
        return ''
    return bleach.clean(str(text), tags=[], strip=True).strip()


def check_rate_limit(action_key: str, min_interval_sec: int = 5) -> bool:
    """Ограничение частоты запросов в рамках сессии (защита от спам-заявок)."""
    now_ts = time.time()
    last_ts = session.get(f'rl_{action_key}', 0)
    if now_ts - last_ts < min_interval_sec:
        return False
    session[f'rl_{action_key}'] = now_ts
    return True


def ensure_system_accounts():
    """Гарантирует существование 4 демонстрационных аккаунтов и профилей."""
    owner = User.query.filter_by(email='owner@kidcare.ru').first()
    if not owner:
        owner = User(email='owner@kidcare.ru', role='owner')
        owner.full_name = 'Сидики Дианка'
        owner.phone = '+79991110001'
        owner.set_password('owner123')
        db.session.add(owner)
    elif owner.role != 'owner':
        owner.role = 'owner'

    admin = User.query.filter_by(email='admin@kidcare.ru').first()
    if not admin:
        admin = User(email='admin@kidcare.ru', role='admin')
        admin.full_name = 'Соколова Анна Игоревна'
        admin.phone = '+79991110002'
        admin.set_password('admin123')
        db.session.add(admin)

    doctor = User.query.filter_by(email='doctor1@kidcare.ru').first()
    if not doctor:
        doctor = User(email='doctor1@kidcare.ru', role='worker')
        doctor.full_name = 'Морозова Елена Сергеевна'
        doctor.phone = '+79991110003'
        doctor.set_password('doctor123')
        db.session.add(doctor)
        db.session.flush()
        db.session.add(
            DoctorProfile(
                user_id=doctor.id,
                specialty='Педиатр участковый',
                cabinet='Каб. 102',
                schedule_info='Пн–Пт 08:00–16:00',
                experience_years=11,
                accepts_home_visits=True,
                bio='Участковый врач-педиатр, специалист по ведению детей раннего возраста и вакцинопрофилактике.',
            )
        )

    parent = User.query.filter_by(email='parent1@kidcare.ru').first()
    if not parent:
        parent = User(email='parent1@kidcare.ru', role='client')
        parent.full_name = 'Волков Дмитрий Алексеевич'
        parent.phone = '+79991110004'
        parent.passport_data = '4522 445566'
        parent.set_password('parent123')
        db.session.add(parent)
        db.session.flush()
        ch = ChildProfile(parent_id=parent.id, birth_year=2021, blood_group='O(I) Rh+')
        ch.full_name = 'Волков Артём Дмитриевич'
        ch.birth_date = '14.05.2021'
        ch.birth_certificate = 'II-АГ № 482910'
        ch.oms_policy = '7700123456789012'
        ch.snils = '184-290-112 45'
        ch.home_address = 'г. Москва, ул. Солнечная, д. 12, кв. 34'
        ch.allergies_notes = 'Сезонный поллиноз'
        db.session.add(ch)

    db.session.commit()


with app.app_context():
    db.create_all()
    ensure_system_accounts()


# ─────────────────────────────────────────────
# ПРОВЕРКА СЕССИЙ С ТОКЕНОМ НА 5 МИНУТ (300 СЕК)
# ─────────────────────────────────────────────
@app.before_request
def validate_session():
    """
    Контроль 5-минутного токена сессии в БД (UserSession):
    - Для неавторизованных пользователей (guest) и owner проверка не применяется.
    - Для client, worker и admin проверяется активность и срок жизни токена (300 сек).
    """
    if request.endpoint in ('static', 'logout', 'login', 'register', 'index', 'doctors', 'queue_board'):
        return

    if current_user.is_authenticated:
        if current_user.role == 'owner':
            return

        token = session.get('auth_token')
        if not token:
            logout_user()
            session.pop('auth_token', None)
            flash('Сессия авторизации не найдена. Пожалуйста, войдите снова.', 'warning')
            return redirect(url_for('login'))

        user_sess = UserSession.query.filter_by(token=token).first()
        if not user_sess or not user_sess.is_active:
            logout_user()
            session.pop('auth_token', None)
            flash('Ваша сессия была завершена администратором или отозвана.', 'danger')
            return redirect(url_for('login'))

        if user_sess.is_expired():
            user_sess.is_active = False
            db.session.commit()
            AuditLog.log_event(
                current_user.id,
                'SESSION_EXPIRED',
                f'Истёк 5-минутный токен сессии для {current_user.email}',
                client_ip(),
                client_ua(),
            )
            logout_user()
            session.pop('auth_token', None)
            flash('Срок действия токена авторизации (5 минут) истёк. Войдите снова.', 'info')
            return redirect(url_for('login'))


@app.context_processor
def inject_session_info():
    """Передаёт данные текущей сессии в шаблоны для живого таймера в навбаре."""
    if current_user.is_authenticated and current_user.role != 'owner':
        token = session.get('auth_token')
        if token:
            user_sess = UserSession.query.filter_by(token=token, is_active=True).first()
            if user_sess and not user_sess.is_expired():
                return {'current_session': user_sess}
    return {'current_session': None}


def verify_child_access(child: ChildProfile, action_label: str = 'VIEW_CHILD'):
    """
    Строгое разграничение доступа к ПДн несовершеннолетнего (защита от IDOR):
    - client (родитель) может обращаться ТОЛЬКО к картам своих детей (parent_id == current_user.id).
    - worker (врач), admin и owner имеют доступ с обязательной фиксацией в AuditLog.
    """
    if current_user.role == 'client':
        if child.parent_id != current_user.id:
            AuditLog.log_event(
                current_user.id,
                'IDOR_ATTEMPT',
                f'Попытка несанкционированного доступа ({action_label}) к карте ребёнка #{child.id}',
                client_ip(),
                client_ua(),
            )
            abort(403)
    elif current_user.role in ('worker', 'admin', 'owner'):
        AuditLog.log_event(
            current_user.id,
            'MINOR_PII_ACCESS',
            f'Доступ ({action_label}) сотрудника {current_user.email} к карте ребёнка #{child.id}',
            client_ip(),
            client_ua(),
        )
    else:
        abort(403)


# ─────────────────────────────────────────────
# ГЛАВНАЯ И ПУБЛИЧНЫЕ РАЗДЕЛЫ (ДОСТУПНО ДЛЯ GUEST)
# ─────────────────────────────────────────────
@app.route('/')
def index():
    stats = {
        'doctors_count': User.query.filter_by(role='worker').count(),
        'tickets_count': QueueTicket.query.count(),
        'vaccinations_count': VaccinationRecord.query.count(),
        'visits_count': HomeVisitRequest.query.count(),
    }
    return render_template('index.html', stats=stats)


@app.route('/doctors')
def doctors():
    """Каталог врачей поликлиники (доступен guest и авторизованным пользователям)."""
    form = DoctorSearchForm(request.args, meta={'csrf': False})
    query = db.session.query(User, DoctorProfile).join(DoctorProfile, User.id == DoctorProfile.user_id).filter(User.role == 'worker')

    specialty = request.args.get('specialty', '').strip()
    home_only = request.args.get('home_only', '') == 'y'

    if specialty:
        query = query.filter(DoctorProfile.specialty.ilike(f'%{specialty}%'))
    if home_only:
        query = query.filter(DoctorProfile.accepts_home_visits.is_(True))

    doctors_list = query.order_by(User.id.asc()).all()
    return render_template('doctors.html', doctors=doctors_list, form=form, specialty=specialty, home_only=home_only)


@app.route('/doctors/<int:doctor_id>/reviews', methods=['GET', 'POST'])
def doctor_reviews(doctor_id):
    doctor = User.query.get_or_404(doctor_id)
    if doctor.role != 'worker':
        abort(404)

    form = ReviewForm()
    if form.validate_on_submit():
        if not current_user.is_authenticated:
            flash('Войдите как родитель, чтобы оставить отзыв.', 'warning')
            return redirect(url_for('login'))
        if current_user.role not in ('client', 'admin', 'owner'):
            abort(403)
        if not check_rate_limit('review', min_interval_sec=5):
            flash('Слишком частая отправка отзывов. Подождите 5 секунд.', 'warning')
            return redirect(url_for('doctor_reviews', doctor_id=doctor_id))

        safe_comment = clean_text(form.comment.data)
        review = DoctorReview(
            doctor_id=doctor.id,
            parent_id=current_user.id,
            rating=form.rating.data,
            comment=safe_comment,
        )
        db.session.add(review)
        db.session.commit()
        AuditLog.log_event(current_user.id, 'REVIEW_CREATED', f'Отзыв врачу #{doctor.id}', client_ip(), client_ua())
        flash('Отзыв опубликован (XSS-фильтрация выполнена).', 'success')
        return redirect(url_for('doctor_reviews', doctor_id=doctor_id))

    reviews_list = DoctorReview.query.filter_by(doctor_id=doctor_id).order_by(DoctorReview.created_at.desc()).all()
    return render_template('doctor_reviews.html', doctor=doctor, reviews=reviews_list, form=form)


# ─────────────────────────────────────────────
# АВТОРИЗАЦИЯ И ПРОФИЛЬ
# ─────────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash('Пользователь с таким email уже зарегистрирован.', 'danger')
            return redirect(url_for('register'))

        new_user = User(email=email, role='client')
        new_user.full_name = clean_text(form.full_name.data)
        new_user.phone = clean_text(form.phone.data)
        new_user.set_password(form.password.data)
        db.session.add(new_user)
        db.session.commit()

        AuditLog.log_event(new_user.id, 'USER_REGISTERED', f'Регистрация родителя {email}', client_ip(), client_ua())
        flash('Регистрация успешна! Войдите в систему.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated and request.method == 'GET':
        return redirect(url_for('index'))
    form = LoginForm()
    if form.validate_on_submit():
        if current_user.is_authenticated:
            logout_user()
            session.pop('auth_token', None)

        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(form.password.data):
            login_user(user)
            session.permanent = True

            if user.role == 'owner':
                session.pop('auth_token', None)
                AuditLog.log_event(user.id, 'LOGIN_OWNER', f'Вход главврача {email}', client_ip(), client_ua())
                flash('Вход выполнен под учетной записью Главврача (owner).', 'success')
                return redirect(url_for('index'))

            token = secrets.token_urlsafe(32)
            now = utc_now()
            expires_at = now + timedelta(seconds=app.config['SESSION_TOKEN_TTL_SECONDS'])

            user_sess = UserSession(
                user_id=user.id,
                token=token,
                created_at=now,
                expires_at=expires_at,
                is_active=True,
                ip_address=client_ip(),
                user_agent=client_ua(),
            )
            db.session.add(user_sess)
            db.session.commit()

            session['auth_token'] = token
            AuditLog.log_event(user.id, 'LOGIN_SUCCESS', f'Вход {email} (роль {user.role}), токен 5 мин', client_ip(), client_ua())
            flash('Авторизация успешна! Сессионный токен активен 5 минут.', 'success')
            return redirect(url_for('index'))

        AuditLog.log_event(None, 'LOGIN_FAILED', f'Неудачная попытка входа для {email}', client_ip(), client_ua())
        flash('Неверный email или пароль.', 'danger')
    return render_template('login.html', form=form)


@app.route('/logout')
@login_required
def logout():
    token = session.get('auth_token')
    if token:
        user_sess = UserSession.query.filter_by(token=token).first()
        if user_sess:
            user_sess.is_active = False
            db.session.commit()
    AuditLog.log_event(current_user.id, 'LOGOUT', f'Выход пользователя {current_user.email}', client_ip(), client_ua())
    logout_user()
    session.pop('auth_token', None)
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('index'))


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    profile_form = UserProfileForm(obj=current_user)
    password_form = UserChangePasswordForm()

    if request.method == 'GET':
        profile_form.full_name.data = current_user.full_name
        profile_form.phone.data = current_user.phone or ''
        profile_form.passport_data.data = current_user.passport_data or ''

    if profile_form.validate_on_submit() and 'update_profile' in request.form:
        current_user.full_name = clean_text(profile_form.full_name.data)
        current_user.phone = clean_text(profile_form.phone.data)
        current_user.passport_data = clean_text(profile_form.passport_data.data)
        db.session.commit()
        AuditLog.log_event(current_user.id, 'PROFILE_UPDATED', 'Обновление зашифрованных ПДн профиля', client_ip(), client_ua())
        flash('Профиль обновлён (данные зашифрованы Fernet).', 'success')
        return redirect(url_for('profile'))

    return render_template('profile.html', profile_form=profile_form, password_form=password_form)


@app.route('/profile/change_password', methods=['POST'])
@login_required
def profile_change_password():
    form = UserChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.old_password.data):
            flash('Неверный текущий пароль!', 'danger')
            return redirect(url_for('profile'))
        current_user.set_password(form.new_password.data)
        db.session.commit()
        AuditLog.log_event(current_user.id, 'PASSWORD_CHANGED', 'Самостоятельная смена пароля', client_ip(), client_ua())
        flash('Пароль успешно изменён.', 'success')
        return redirect(url_for('profile'))

    for error_list in form.errors.values():
        for error in error_list:
            flash(f'Ошибка: {error}', 'danger')
    return redirect(url_for('profile'))


# ─────────────────────────────────────────────
# КАРТЫ НЕСОВЕРШЕННОЛЕТНИХ И ПРИВИВОЧНЫЙ СЕРТИФИКАТ
# ─────────────────────────────────────────────
@app.route('/children', methods=['GET', 'POST'])
@login_required
def children_list():
    if current_user.role not in ('client', 'worker', 'admin', 'owner'):
        abort(403)

    form = ChildProfileForm()
    if form.validate_on_submit():
        if current_user.role not in ('client', 'admin', 'owner'):
            abort(403)
        child = ChildProfile(
            parent_id=current_user.id,
            birth_year=form.birth_year.data,
            blood_group=form.blood_group.data,
        )
        child.full_name = clean_text(form.full_name.data)
        child.birth_date = clean_text(form.birth_date.data)
        child.birth_certificate = clean_text(form.birth_certificate.data)
        child.oms_policy = clean_text(form.oms_policy.data)
        child.snils = clean_text(form.snils.data)
        child.home_address = clean_text(form.home_address.data)
        child.allergies_notes = clean_text(form.allergies_notes.data)
        db.session.add(child)
        db.session.commit()
        AuditLog.log_event(current_user.id, 'CHILD_CREATED', f'Добавлена зашифрованная карта ребёнка #{child.id}', client_ip(), client_ua())
        flash('Карта несовершеннолетнего пациента добавлена (ПДн зашифрованы Fernet).', 'success')
        return redirect(url_for('children_list'))

    if current_user.role == 'client':
        children = ChildProfile.query.filter_by(parent_id=current_user.id).order_by(ChildProfile.id.desc()).all()
    else:
        children = ChildProfile.query.order_by(ChildProfile.id.asc()).limit(100).all()

    return render_template('children.html', children=children, form=form)


@app.route('/children/<int:child_id>', methods=['GET', 'POST'])
@login_required
def child_card(child_id):
    """
    Карта ребёнка и его электронный прививочный сертификат.
    Защита от IDOR + ЭЦП HMAC-SHA256 на каждой записи вакцинации.
    """
    child = ChildProfile.query.get_or_404(child_id)
    verify_child_access(child, 'VIEW_CERTIFICATE')

    vac_form = VaccinationForm()
    if vac_form.validate_on_submit():
        if current_user.role not in ('worker', 'owner'):
            AuditLog.log_event(
                current_user.id,
                'UNAUTHORIZED_VACCINATION_WRITE',
                f'Попытка записи в прививочный сертификат ребёнка #{child.id} ролью {current_user.role}',
                client_ip(),
                client_ua(),
            )
            abort(403)

        rec = VaccinationRecord(
            child_id=child.id,
            doctor_id=current_user.id,
            vaccine_name=clean_text(vac_form.vaccine_name.data),
            dose_number=vac_form.dose_number.data,
            administered_at=vac_form.administered_at.data,
            next_due_at=vac_form.next_due_at.data,
            status=vac_form.status.data,
        )
        rec.batch_number = clean_text(vac_form.batch_number.data)
        rec.reaction_notes = clean_text(vac_form.reaction_notes.data)
        rec.sign_record()
        db.session.add(rec)
        db.session.commit()

        AuditLog.log_event(
            current_user.id,
            'VACCINATION_SIGNED',
            f'Внесена и подписана HMAC-SHA256 прививка #{rec.id} для ребёнка #{child.id}',
            client_ip(),
            client_ua(),
        )
        flash('Запись прививочного сертификата сохранена и подписана ЭЦП (HMAC-SHA256).', 'success')
        return redirect(url_for('child_card', child_id=child.id))

    vaccinations = VaccinationRecord.query.filter_by(child_id=child.id).order_by(VaccinationRecord.administered_at.desc()).all()
    vac_rows = [(v, v.verify_signature()) for v in vaccinations]
    return render_template('child_card.html', child=child, vac_rows=vac_rows, vac_form=vac_form)


# ─────────────────────────────────────────────
# ЭЛЕКТРОННАЯ ОЧЕРЕДЬ (ОБЕЗЛИЧЕННОЕ ТАБЛО + RACE CONDITION PROTECTION)
# ─────────────────────────────────────────────
@app.route('/queue')
def queue_board():
    """
    Публичное табло электронной очереди (доступно guest).
    Отображаются ТОЛЬКО обезличенные номера талонов, кабинет и статус — без ФИО детей!
    """
    active_tickets = (
        QueueTicket.query
        .filter(QueueTicket.status.in_(['called', 'in_progress', 'waiting']))
        .order_by(
            db.case(
                (QueueTicket.status == 'in_progress', 1),
                (QueueTicket.status == 'called', 2),
                else_=3,
            ),
            QueueTicket.id.desc(),
        )
        .limit(30)
        .all()
    )
    my_tickets = []
    if current_user.is_authenticated and current_user.role == 'client':
        my_tickets = QueueTicket.query.filter_by(parent_id=current_user.id).order_by(QueueTicket.id.desc()).limit(15).all()
    return render_template('queue.html', active_tickets=active_tickets, my_tickets=my_tickets)


@app.route('/queue/take', methods=['GET', 'POST'])
@login_required
def take_ticket():
    """Выдача талона электронной очереди (защита от IDOR, спама и Race Condition)."""
    if current_user.role not in ('client', 'admin', 'owner'):
        abort(403)

    if current_user.role == 'client':
        children = ChildProfile.query.filter_by(parent_id=current_user.id).all()
    else:
        children = ChildProfile.query.limit(50).all()

    doctors_list = db.session.query(User, DoctorProfile).join(DoctorProfile, User.id == DoctorProfile.user_id).filter(User.role == 'worker').all()

    form = QueueTicketForm()
    form.child_id.choices = [(c.id, f"{c.full_name} ({c.birth_date})") for c in children]
    form.doctor_id.choices = [(u.id, f"{u.full_name} — {p.specialty} ({p.cabinet})") for u, p in doctors_list]

    if request.method == 'GET':
        form.queue_date.data = date(2026, 12, 14)
        pre_doc = request.args.get('doctor_id', type=int)
        if pre_doc and any(u.id == pre_doc for u, _ in doctors_list):
            form.doctor_id.data = pre_doc

    if form.validate_on_submit():
        if not children:
            flash('Сначала добавьте карту ребёнка в разделе «Мои дети».', 'warning')
            return redirect(url_for('children_list'))

        if not check_rate_limit('queue_ticket', min_interval_sec=5):
            AuditLog.log_event(current_user.id, 'RATE_LIMIT_QUEUE', 'Слишком частая попытка взятия талона (< 5 сек)', client_ip(), client_ua())
            flash('Ограничение частоты запросов: подождите 5 секунд перед повторной записью.', 'warning')
            return redirect(url_for('take_ticket'))

        child = ChildProfile.query.get_or_404(form.child_id.data)
        if current_user.role == 'client' and child.parent_id != current_user.id:
            AuditLog.log_event(current_user.id, 'IDOR_ATTEMPT', f'Попытка записи в очередь чужого ребёнка #{child.id}', client_ip(), client_ua())
            abort(403)

        doctor = User.query.get_or_404(form.doctor_id.data)
        if doctor.role != 'worker' or not doctor.doctor_profile:
            abort(404)

        # Защита от Race Condition через блокировку строк при расчёте следующего номера талона
        last_ticket = (
            db.session.query(QueueTicket)
            .filter_by(queue_date=form.queue_date.data)
            .with_for_update()
            .order_by(QueueTicket.id.desc())
            .first()
        )
        next_num = (last_ticket.id + 1) if last_ticket else 1
        prefix = 'Г' if form.priority.data == 'infant' else ('С' if form.priority.data == 'urgent' else 'П')
        code = f"{prefix}-{next_num:04d}"

        ticket = QueueTicket(
            ticket_code=code,
            queue_date=form.queue_date.data,
            cabinet=doctor.doctor_profile.cabinet,
            child_id=child.id,
            parent_id=child.parent_id,
            doctor_id=doctor.id,
            visit_reason=clean_text(form.visit_reason.data),
            priority=form.priority.data,
            status='waiting',
        )
        db.session.add(ticket)
        db.session.commit()

        AuditLog.log_event(current_user.id, 'QUEUE_TICKET_ISSUED', f'Выдан талон {code} к врачу #{doctor.id}', client_ip(), client_ua())
        flash(f'Электронный талон {code} ({doctor.doctor_profile.cabinet}) успешно оформлен!', 'success')
        return redirect(url_for('queue_board'))

    return render_template('take_ticket.html', form=form, has_children=bool(children))


@app.route('/queue/<int:ticket_id>/cancel', methods=['POST'])
@login_required
def cancel_ticket(ticket_id):
    ticket = QueueTicket.query.get_or_404(ticket_id)
    if current_user.role == 'client' and ticket.parent_id != current_user.id:
        abort(403)
    if current_user.role not in ('client', 'worker', 'admin', 'owner'):
        abort(403)
    ticket.status = 'cancelled'
    db.session.commit()
    AuditLog.log_event(current_user.id, 'QUEUE_TICKET_CANCELLED', f'Отмена талона {ticket.ticket_code}', client_ip(), client_ua())
    flash(f'Талон {ticket.ticket_code} отменён.', 'info')
    return redirect(url_for('queue_board'))


@app.route('/queue/<int:ticket_id>/status', methods=['POST'])
@login_required
def doctor_update_ticket(ticket_id):
    """Управление электронной очередью врачом."""
    if current_user.role not in ('worker', 'admin', 'owner'):
        abort(403)
    ticket = QueueTicket.query.get_or_404(ticket_id)
    if current_user.role == 'worker' and ticket.doctor_id != current_user.id:
        abort(403)

    new_status = request.form.get('status', '').strip()
    if new_status not in ('called', 'in_progress', 'completed', 'cancelled'):
        flash('Недопустимый статус талона.', 'danger')
        return redirect(url_for('doctor_workspace'))

    ticket.status = new_status
    if new_status == 'called':
        ticket.called_at = utc_now()
    db.session.commit()
    AuditLog.log_event(current_user.id, 'QUEUE_STATUS_UPDATED', f'Талон {ticket.ticket_code} -> {new_status}', client_ip(), client_ua())
    flash(f'Статус талона {ticket.ticket_code} изменён на «{new_status}».', 'success')
    return redirect(url_for('doctor_workspace'))


# ─────────────────────────────────────────────
# КАБИНЕТ ВРАЧА (WORKER)
# ─────────────────────────────────────────────
@app.route('/doctor/workspace')
@login_required
def doctor_workspace():
    if current_user.role not in ('worker', 'owner', 'admin'):
        abort(403)

    if current_user.role == 'worker':
        tickets = (
            QueueTicket.query
            .filter(QueueTicket.doctor_id == current_user.id, QueueTicket.status.in_(['waiting', 'called', 'in_progress']))
            .order_by(QueueTicket.id.desc())
            .limit(30)
            .all()
        )
        visits = (
            HomeVisitRequest.query
            .filter(
                (HomeVisitRequest.doctor_id == current_user.id) | (HomeVisitRequest.status == 'pending')
            )
            .order_by(HomeVisitRequest.id.desc())
            .limit(30)
            .all()
        )
    else:
        tickets = QueueTicket.query.filter(QueueTicket.status.in_(['waiting', 'called', 'in_progress'])).order_by(QueueTicket.id.desc()).limit(30).all()
        visits = HomeVisitRequest.query.order_by(HomeVisitRequest.id.desc()).limit(30).all()

    visit_form = DoctorVisitUpdateForm()
    return render_template('doctor_workspace.html', tickets=tickets, visits=visits, visit_form=visit_form)


# ─────────────────────────────────────────────
# ВЫЗОВ ВРАЧА НА ДОМ
# ─────────────────────────────────────────────
@app.route('/home-visits', methods=['GET', 'POST'])
@login_required
def home_visits():
    if current_user.role not in ('client', 'worker', 'admin', 'owner'):
        abort(403)

    children = ChildProfile.query.filter_by(parent_id=current_user.id).all() if current_user.role == 'client' else ChildProfile.query.limit(50).all()
    home_doctors = (
        db.session.query(User, DoctorProfile)
        .join(DoctorProfile, User.id == DoctorProfile.user_id)
        .filter(User.role == 'worker', DoctorProfile.accepts_home_visits.is_(True))
        .all()
    )

    form = HomeVisitForm()
    form.child_id.choices = [(c.id, f"{c.full_name} ({c.birth_date})") for c in children]
    form.doctor_id.choices = [(0, 'Любой свободный дежурный педиатр')] + [
        (u.id, f"{u.full_name} ({p.specialty})") for u, p in home_doctors
    ]

    if request.method == 'GET' and children:
        form.address.data = children[0].home_address or ''

    if form.validate_on_submit():
        if current_user.role not in ('client', 'admin', 'owner'):
            abort(403)
        if not children:
            flash('Сначала добавьте карту ребёнка.', 'warning')
            return redirect(url_for('children_list'))

        if not check_rate_limit('home_visit', min_interval_sec=5):
            AuditLog.log_event(current_user.id, 'RATE_LIMIT_HOME_VISIT', 'Спам-попытка вызова врача на дом (< 5 сек)', client_ip(), client_ua())
            flash('Слишком частая отправка заявок. Подождите 5 секунд.', 'warning')
            return redirect(url_for('home_visits'))

        child = ChildProfile.query.get_or_404(form.child_id.data)
        if current_user.role == 'client' and child.parent_id != current_user.id:
            AuditLog.log_event(current_user.id, 'IDOR_ATTEMPT', f'Попытка вызова врача для чужого ребёнка #{child.id}', client_ip(), client_ua())
            abort(403)

        doc_id = form.doctor_id.data if form.doctor_id.data and form.doctor_id.data > 0 else None
        hv = HomeVisitRequest(
            child_id=child.id,
            parent_id=child.parent_id,
            doctor_id=doc_id,
            requested_date=utc_now(),
            preferred_window=form.preferred_window.data,
            urgency=form.urgency.data,
            status='assigned' if doc_id else 'pending',
        )
        hv.address = clean_text(form.address.data)
        hv.symptoms = clean_text(form.symptoms.data)
        db.session.add(hv)
        db.session.commit()

        AuditLog.log_event(current_user.id, 'HOME_VISIT_CREATED', f'Оформлен вызов врача #{hv.id} для ребёнка #{child.id}', client_ip(), client_ua())
        flash('Вызов врача на дом оформлен (адрес и симптомы зашифрованы Fernet).', 'success')
        return redirect(url_for('home_visits'))

    if current_user.role == 'client':
        visits = HomeVisitRequest.query.filter_by(parent_id=current_user.id).order_by(HomeVisitRequest.id.desc()).limit(30).all()
    else:
        visits = HomeVisitRequest.query.order_by(HomeVisitRequest.id.desc()).limit(50).all()

    return render_template('home_visits.html', visits=visits, form=form, has_children=bool(children))


@app.route('/home-visits/<int:visit_id>/update', methods=['POST'])
@login_required
def update_home_visit(visit_id):
    if current_user.role not in ('worker', 'admin', 'owner'):
        abort(403)

    hv = HomeVisitRequest.query.get_or_404(visit_id)
    form = DoctorVisitUpdateForm()
    if form.validate_on_submit():
        hv.status = form.status.data
        if current_user.role == 'worker' and not hv.doctor_id:
            hv.doctor_id = current_user.id
        if form.doctor_conclusion.data:
            hv.doctor_conclusion = clean_text(form.doctor_conclusion.data)
        db.session.commit()
        AuditLog.log_event(current_user.id, 'HOME_VISIT_UPDATED', f'Обновлён вызов #{hv.id} -> {hv.status}', client_ip(), client_ua())
        flash(f'Вызов #{hv.id} обновлён.', 'success')
    else:
        flash('Ошибка обновления вызова.', 'danger')
    return redirect(url_for('doctor_workspace'))


# ─────────────────────────────────────────────
# ПАНЕЛЬ АДМИНИСТРАТОРА И ГЛАВВРАЧА (OWNER)
# ─────────────────────────────────────────────
@app.route('/admin')
@login_required
def admin_panel():
    if current_user.role not in ('admin', 'owner'):
        abort(403)

    users = User.query.order_by(User.id.asc()).limit(150).all()
    reviews = DoctorReview.query.order_by(DoctorReview.created_at.desc()).limit(50).all()
    sessions = UserSession.query.order_by(UserSession.created_at.desc()).limit(60).all()
    audit_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(60).all()

    chain_ok, chain_count, chain_msg = AuditLog.verify_chain()
    sample_vacs = VaccinationRecord.query.order_by(VaccinationRecord.id.desc()).limit(100).all()
    invalid_vacs = [v for v in sample_vacs if not v.verify_signature()]

    return render_template(
        'admin.html',
        users=users,
        reviews=reviews,
        sessions=sessions,
        audit_logs=audit_logs,
        chain_ok=chain_ok,
        chain_count=chain_count,
        chain_msg=chain_msg,
        checked_vacs=len(sample_vacs),
        invalid_vacs=invalid_vacs,
    )


@app.route('/admin/verify-audit', methods=['POST'])
@login_required
def admin_verify_audit():
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    ok, count, msg = AuditLog.verify_chain()
    flash(f'Проверка цепочки хешей AuditLog: {msg}', 'success' if ok else 'danger')
    return redirect(url_for('admin_panel'))


@app.route('/admin/verify-certificates', methods=['POST'])
@login_required
def admin_verify_certificates():
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    records = VaccinationRecord.query.order_by(VaccinationRecord.id.desc()).limit(300).all()
    bad = [r.id for r in records if not r.verify_signature()]
    if bad:
        AuditLog.log_event(current_user.id, 'HMAC_TAMPER_DETECTED', f'Обнаружена подделка ЭЦП сертификатов: {bad[:10]}', client_ip(), client_ua())
        flash(f'ВНИМАНИЕ! Обнаружено {len(bad)} записей с нарушенной ЭЦП HMAC-SHA256 (ID: {bad[:5]})!', 'danger')
    else:
        AuditLog.log_event(current_user.id, 'HMAC_AUDIT_OK', f'Проверено {len(records)} прививочных записей: подделок нет', client_ip(), client_ua())
        flash(f'Проверено {len(records)} прививочных записей: все ЭЦП HMAC-SHA256 подлинны.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/logout', methods=['POST'])
@login_required
def admin_logout_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = User.query.get_or_404(user_id)
    if not current_user.can_logout_user(target):
        flash('Недостаточно прав для завершения сессии администратора или главврача!', 'danger')
        abort(403)

    active = UserSession.query.filter_by(user_id=target.id, is_active=True).all()
    for s in active:
        s.is_active = False
    db.session.commit()
    AuditLog.log_event(current_user.id, 'FORCE_LOGOUT', f'Принудительный разлогин {target.email}', client_ip(), client_ua())

    if target.id == current_user.id:
        logout_user()
        session.pop('auth_token', None)
        return redirect(url_for('login'))

    flash(f'Пользователь {target.email} разлогинен (завершено сессий: {len(active)}).', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/sessions/<int:session_id>/revoke', methods=['POST'])
@login_required
def admin_revoke_session(session_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    sess = UserSession.query.get_or_404(session_id)
    if not current_user.can_logout_user(sess.user):
        abort(403)
    sess.is_active = False
    db.session.commit()
    AuditLog.log_event(current_user.id, 'SESSION_REVOKED', f'Отозвана сессия #{sess.id} ({sess.user.email})', client_ip(), client_ua())
    flash(f'Сессия #{sess.id} отозвана.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_password', methods=['POST'])
@login_required
def admin_change_password(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = User.query.get_or_404(user_id)
    if not current_user.can_manage_user(target):
        flash('Администратор не может менять пароль другим администраторам и главврачу!', 'danger')
        abort(403)

    new_password = request.form.get('new_password', '').strip()
    if len(new_password) < 6:
        flash('Пароль должен содержать минимум 6 символов!', 'danger')
        return redirect(url_for('admin_panel'))

    target.set_password(new_password)
    if target.id == current_user.id:
        cur_tok = session.get('auth_token')
        UserSession.query.filter(UserSession.user_id == target.id, UserSession.token != cur_tok).update({'is_active': False})
    else:
        UserSession.query.filter_by(user_id=target.id).update({'is_active': False})
    db.session.commit()
    AuditLog.log_event(current_user.id, 'ADMIN_PASSWORD_RESET', f'Сброс пароля для {target.email}', client_ip(), client_ua())
    flash(f'Пароль для {target.email} изменён.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/change_role', methods=['POST'])
@login_required
def admin_change_role(user_id):
    if current_user.role != 'owner':
        flash('Только главврач (owner) может менять роли пользователей!', 'danger')
        abort(403)

    target = User.query.get_or_404(user_id)
    new_role = request.form.get('role', '').strip()
    if new_role not in ASSIGNABLE_ROLES:
        flash('Недопустимая роль!', 'danger')
        return redirect(url_for('admin_panel'))

    if target.id == current_user.id and new_role != 'owner':
        flash('Главврач не может понизить свою собственную роль.', 'warning')
        return redirect(url_for('admin_panel'))

    old_role = target.role
    target.role = new_role
    if new_role == 'worker' and not target.doctor_profile:
        db.session.add(DoctorProfile(user_id=target.id, specialty='Педиатр', cabinet='Каб. 101'))
    db.session.commit()
    AuditLog.log_event(current_user.id, 'ROLE_CHANGED', f'Смена роли {target.email}: {old_role} -> {new_role}', client_ip(), client_ua())
    flash(f'Роль {target.email} изменена с {old_role} на {new_role}.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
def admin_delete_user(user_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    target = User.query.get_or_404(user_id)
    if not current_user.can_delete_user(target):
        flash('Недостаточно прав для удаления этой учетной записи!', 'danger')
        abort(403)

    email = target.email
    QueueTicket.query.filter((QueueTicket.parent_id == target.id) | (QueueTicket.doctor_id == target.id)).delete()
    HomeVisitRequest.query.filter((HomeVisitRequest.parent_id == target.id) | (HomeVisitRequest.doctor_id == target.id)).delete()
    DoctorReview.query.filter((DoctorReview.parent_id == target.id) | (DoctorReview.doctor_id == target.id)).delete()
    db.session.delete(target)
    db.session.commit()
    AuditLog.log_event(current_user.id, 'USER_DELETED', f'Удалён пользователь {email}', client_ip(), client_ua())
    flash(f'Пользователь {email} удалён.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/reviews/<int:review_id>/delete', methods=['POST'])
@login_required
def delete_review(review_id):
    if current_user.role not in ('admin', 'owner'):
        abort(403)
    review = DoctorReview.query.get_or_404(review_id)
    db.session.delete(review)
    db.session.commit()
    AuditLog.log_event(current_user.id, 'REVIEW_DELETED', f'Удалён отзыв #{review_id}', client_ip(), client_ua())
    flash('Отзыв удалён.', 'success')
    return redirect(url_for('admin_panel'))


if __name__ == '__main__':
    app.run(debug=True)
