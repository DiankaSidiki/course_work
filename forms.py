from flask_wtf import FlaskForm
from wtforms import (
    BooleanField,
    DateField,
    IntegerField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.validators import DataRequired, Email, EqualTo, Length, NumberRange, Optional


class RegisterForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    full_name = StringField('ФИО родителя / законного представителя', validators=[DataRequired(), Length(min=3, max=120)])
    phone = StringField('Контактный телефон', validators=[DataRequired(), Length(min=6, max=30)])
    password = PasswordField('Пароль', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Повторите пароль', validators=[DataRequired(), EqualTo('password', message='Пароли должны совпадать')])
    submit = SubmitField('Зарегистрироваться')


class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Пароль', validators=[DataRequired()])
    submit = SubmitField('Войти')


class DoctorSearchForm(FlaskForm):
    """Форма поиска врача — GET-параметры, CSRF отключён."""
    specialty = StringField('Специальность', validators=[Optional()])
    home_only = BooleanField('Выезд на дом', validators=[Optional()])
    submit = SubmitField('Найти')


class UserProfileForm(FlaskForm):
    full_name = StringField('ФИО', validators=[DataRequired(), Length(min=2, max=120)])
    phone = StringField('Телефон', validators=[Optional(), Length(max=30)])
    passport_data = StringField('Паспортные данные (шифруются Fernet)', validators=[Optional(), Length(max=80)])
    submit = SubmitField('Сохранить профиль')


class UserChangePasswordForm(FlaskForm):
    old_password = PasswordField('Текущий пароль', validators=[DataRequired()])
    new_password = PasswordField('Новый пароль', validators=[DataRequired(), Length(min=6, message='Минимум 6 символов')])
    confirm_password = PasswordField('Подтверждение пароля', validators=[DataRequired(), EqualTo('new_password', message='Пароли должны совпадать')])
    submit = SubmitField('Сменить пароль')


class ChildProfileForm(FlaskForm):
    """Форма добавления карты несовершеннолетнего пациента (ПДн шифруются Fernet)."""
    full_name = StringField('ФИО ребёнка', validators=[DataRequired(), Length(min=3, max=120)])
    birth_date = StringField('Дата рождения (ДД.ММ.ГГГГ)', validators=[DataRequired(), Length(min=8, max=20)])
    birth_year = IntegerField('Год рождения', validators=[DataRequired(), NumberRange(min=2008, max=2026)])
    blood_group = SelectField('Группа крови', choices=[
        ('O(I) Rh+', 'O(I) Rh+'),
        ('O(I) Rh-', 'O(I) Rh-'),
        ('A(II) Rh+', 'A(II) Rh+'),
        ('A(II) Rh-', 'A(II) Rh-'),
        ('B(III) Rh+', 'B(III) Rh+'),
        ('B(III) Rh-', 'B(III) Rh-'),
        ('AB(IV) Rh+', 'AB(IV) Rh+'),
        ('AB(IV) Rh-', 'AB(IV) Rh-'),
    ], validators=[DataRequired()])
    birth_certificate = StringField('Свидетельство о рождении', validators=[DataRequired(), Length(max=60)])
    oms_policy = StringField('Полис ОМС (16 цифр)', validators=[DataRequired(), Length(min=8, max=30)])
    snils = StringField('СНИЛС ребёнка', validators=[Optional(), Length(max=20)])
    home_address = StringField('Адрес проживания', validators=[DataRequired(), Length(min=5, max=250)])
    allergies_notes = TextAreaField('Аллергоанамнез и хронические особенности', validators=[Optional(), Length(max=1000)])
    submit = SubmitField('Сохранить карту ребёнка')


class QueueTicketForm(FlaskForm):
    """Форма получения талона электронной очереди."""
    child_id = SelectField('Ребёнок', coerce=int, validators=[DataRequired()])
    doctor_id = SelectField('Врач и кабинет', coerce=int, validators=[DataRequired()])
    queue_date = DateField('Дата приёма', format='%Y-%m-%d', validators=[DataRequired()])
    priority = SelectField('Категория очереди', choices=[
        ('normal', 'Плановый приём'),
        ('infant', 'Грудничковый приём (до 1 года)'),
        ('urgent', 'Острая боль / температура (Cito)'),
    ], validators=[DataRequired()])
    visit_reason = StringField('Причина обращения', validators=[DataRequired(), Length(min=3, max=220)])
    submit = SubmitField('Получить электронный талон')


class VaccinationForm(FlaskForm):
    """Форма внесения прививки в сертификат с ЭЦП HMAC-SHA256 (только врач)."""
    vaccine_name = StringField('Наименование вакцины', validators=[DataRequired(), Length(min=3, max=140)])
    dose_number = SelectField('Этап / доза', choices=[
        ('V1', 'V1 (первичная)'),
        ('V2', 'V2 (вторая)'),
        ('V3', 'V3 (третья)'),
        ('RV1', 'RV1 (ревакцинация 1)'),
        ('RV2', 'RV2 (ревакцинация 2)'),
        ('Ежегодная', 'Ежегодная'),
    ], validators=[DataRequired()])
    administered_at = DateField('Дата проведения', format='%Y-%m-%d', validators=[DataRequired()])
    next_due_at = DateField('Дата следующей вакцинации', format='%Y-%m-%d', validators=[Optional()])
    status = SelectField('Статус', choices=[
        ('completed', 'Выполнена'),
        ('planned', 'Запланирована'),
        ('medical_exemption', 'Медотвод'),
    ], validators=[DataRequired()])
    batch_number = StringField('Серия / номер партии (шифруется)', validators=[DataRequired(), Length(max=60)])
    reaction_notes = TextAreaField('Поствакцинальная реакция / примечание', validators=[Optional(), Length(max=500)])
    submit = SubmitField('Подписать ЭЦП и внести в сертификат')


class HomeVisitForm(FlaskForm):
    """Форма вызова врача на дом."""
    child_id = SelectField('Ребёнок', coerce=int, validators=[DataRequired()])
    doctor_id = SelectField('Предпочитаемый педиатр', coerce=int, validators=[Optional()])
    preferred_window = SelectField('Желаемый интервал визита', choices=[
        ('09:00–13:00', 'Утро (09:00–13:00)'),
        ('13:00–17:00', 'День (13:00–17:00)'),
        ('17:00–20:00', 'Вечер (17:00–20:00)'),
    ], validators=[DataRequired()])
    urgency = SelectField('Срочность', choices=[
        ('routine', 'Обычный вызов на дом'),
        ('urgent', 'Срочный вызов (высокая температура / острые симптомы)'),
    ], validators=[DataRequired()])
    address = StringField('Адрес вызова (шифруется Fernet)', validators=[DataRequired(), Length(min=5, max=250)])
    symptoms = TextAreaField('Симптомы, температура, жалобы', validators=[DataRequired(), Length(min=5, max=1500)])
    submit = SubmitField('Вызвать врача на дом')


class DoctorVisitUpdateForm(FlaskForm):
    """Форма обновления статуса и заключения врача по вызову на дом."""
    status = SelectField('Статус вызова', choices=[
        ('assigned', 'Принят врачом'),
        ('on_the_way', 'Врач в пути'),
        ('completed', 'Осмотр завершён'),
        ('cancelled', 'Отменён'),
    ], validators=[DataRequired()])
    doctor_conclusion = TextAreaField('Медицинское заключение (шифруется)', validators=[Optional(), Length(max=1500)])
    submit = SubmitField('Обновить вызов')


class ReviewForm(FlaskForm):
    rating = IntegerField('Оценка (1–5)', validators=[DataRequired(), NumberRange(min=1, max=5)])
    comment = TextAreaField('Отзыв о враче', validators=[DataRequired(), Length(min=3, max=1000)])
    submit = SubmitField('Опубликовать отзыв')


class AdminChangePasswordForm(FlaskForm):
    new_password = PasswordField('Новый пароль', validators=[DataRequired(), Length(min=6)])
    submit = SubmitField('Сохранить пароль')


class ChangeRoleForm(FlaskForm):
    role = SelectField('Новая роль', choices=[
        ('client', 'Родитель (client)'),
        ('worker', 'Врач (worker)'),
        ('admin', 'Администратор (admin)'),
        ('owner', 'Главврач (owner)'),
    ], validators=[DataRequired()])
    submit = SubmitField('Сохранить роль')
