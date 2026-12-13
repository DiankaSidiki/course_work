import random
from datetime import date, datetime, timedelta
from faker import Faker

from app import app
from extensions import db
from models import (
    AuditLog,
    ChildProfile,
    DoctorProfile,
    DoctorReview,
    HomeVisitRequest,
    QueueTicket,
    User,
    VaccinationRecord,
)

fake = Faker('ru_RU')

SPECIALTIES = [
    ('Педиатр участковый', 'Каб. 102', 'Пн–Пт 08:00–16:00', True),
    ('Педиатр (грудничковый приём)', 'Каб. 105', 'Пн–Сб 08:30–15:30', True),
    ('Детский аллерголог-иммунолог', 'Каб. 204', 'Пн, Ср, Пт 09:00–17:00', False),
    ('Детский невролог', 'Каб. 208', 'Вт, Чт, Сб 09:00–16:00', False),
    ('Детский оториноларинголог (ЛОР)', 'Каб. 212', 'Пн–Пт 10:00–18:00', True),
    ('Врач-вакцинолог', 'Каб. 110 (Прививочный)', 'Пн–Пт 08:00–15:00', False),
]

VACCINES = [
    ('БЦЖ-М (туберкулёз)', 'V1'),
    ('Регевак B (гепатит B)', 'V1'),
    ('Пентаксим (АКДС + полиомиелит + Hib)', 'V1'),
    ('Пентаксим (АКДС + полиомиелит + Hib)', 'V2'),
    ('Пентаксим (АКДС + полиомиелит + Hib)', 'V3'),
    ('Превенар 13 (пневмококковая инфекция)', 'V1'),
    ('Вактривир (корь, краснуха, паротит)', 'V1'),
    ('Адасель (дифтерия, столбняк, коклюш)', 'RV2'),
    ('Ультрикс Квадри (грипп)', 'Ежегодная'),
]

VISIT_REASONS = [
    'Плановый профилактический осмотр педиатра',
    'Консультация перед проведением вакцинации',
    'Осмотр при повышении температуры и кашле',
    'Оформление медицинской справки в детский сад / школу',
    'Повторный приём по результатам анализов',
    'Консультация по аллергической реакции',
]

SYMPTOMS_POOL = [
    'Температура 38.2°C с утра, сухой кашель, слабость.',
    'Насморк, боль в горле, температура 37.6°C, снижение аппетита.',
    'Повышение температуры до 38.8°C ночью, озноб, заложенность носа.',
    'Сыпь на щеках и предплечьях, беспокойный сон.',
    'Боль в ухе, температура 37.9°C, ребёнок капризничает.',
]

CONCLUSIONS_POOL = [
    'ОРВИ лёгкой степени тяжести. Назначено обильное питьё и симптоматическая терапия.',
    'Острый ринофарингит. Показан домашний режим 5 дней, повторный осмотр в поликлинике.',
    'Аллергический дерматит. Рекомендована гипоаллергенная диета и антигистаминный препарат.',
    'Состояние удовлетворительное, противопоказаний к плановому наблюдению нет.',
]

BLOOD_GROUPS = ['O(I) Rh+', 'A(II) Rh+', 'B(III) Rh+', 'AB(IV) Rh+', 'O(I) Rh-', 'A(II) Rh-']


def seed_database():
    with app.app_context():
        db.drop_all()
        db.create_all()

        print("Начинаем генерацию данных ИС «Детская поликлиника KidCare» (строго 2026 год)...")

        # 1. Фиксированные демонстрационные учетные записи
        fixed_specs = [
            ('owner@kidcare.ru', 'owner123', 'owner', 'Сидики Дианка', '+79991110001', '4520 112233'),
            ('admin@kidcare.ru', 'admin123', 'admin', 'Соколова Анна Игоревна', '+79991110002', '4521 223344'),
            ('doctor1@kidcare.ru', 'doctor123', 'worker', 'Морозова Елена Сергеевна', '+79991110003', '4519 334455'),
            ('parent1@kidcare.ru', 'parent123', 'client', 'Волков Дмитрий Алексеевич', '+79991110004', '4522 445566'),
        ]

        users = []
        doctors = []
        parents = []

        for email, pwd, role, full_name, phone, passport in fixed_specs:
            u = User(email=email, role=role)
            u.full_name = full_name
            u.phone = phone
            u.passport_data = passport
            u.set_password(pwd)
            u.created_at = datetime(2026, 1, 10, 9, 0, 0)
            db.session.add(u)
            users.append(u)

        # 2. 100 дополнительных пользователей (15 врачей + 85 родителей)
        used_emails = {spec[0] for spec in fixed_specs}
        for i in range(100):
            role = 'worker' if i < 15 else 'client'
            prefix = 'dr' if role == 'worker' else 'parent'
            email = f"{prefix}{i + 2}@kidcare.ru"
            while email in used_emails:
                email = fake.unique.email()
            used_emails.add(email)

            u = User(email=email, role=role)
            u.full_name = fake.name()
            u.phone = f"+79{random.randint(10, 99)}{random.randint(1000000, 9999999)}"
            u.passport_data = f"{random.randint(4500, 4599)} {random.randint(100000, 999999)}"
            u.set_password('password123')
            u.created_at = fake.date_time_between(start_date=datetime(2026, 1, 1), end_date=datetime(2026, 3, 1))
            db.session.add(u)
            users.append(u)

        db.session.commit()

        doctors = [u for u in users if u.role == 'worker']
        parents = [u for u in users if u.role == 'client']
        print(f"Создано {len(users)} пользователей ({len(doctors)} врачей, {len(parents)} родителей)")

        # 3. Профили врачей
        doctor_profiles = []
        for idx, doc in enumerate(doctors):
            spec, cab, sched, home_ok = SPECIALTIES[idx % len(SPECIALTIES)]
            prof = DoctorProfile(
                user_id=doc.id,
                specialty=spec,
                cabinet=cab,
                schedule_info=sched,
                experience_years=random.randint(4, 22),
                accepts_home_visits=home_ok,
                bio=f"Специалист детской поликлиники KidCare ({spec.lower()}). Ведёт плановый и экстренный приём.",
            )
            doctor_profiles.append(prof)
            db.session.add(prof)
        db.session.commit()
        doc_cabinet_map = {p.user_id: p.cabinet for p in doctor_profiles}
        print(f"Создано {len(doctor_profiles)} профилей врачей")

        # 4. Карты несовершеннолетних пациентов (ПДн зашифрованы Fernet)
        children = []
        demo_parent = User.query.filter_by(email='parent1@kidcare.ru').first()
        demo_children_data = [
            ('Волков Артём Дмитриевич', '14.05.2021', 2021, 'II-АГ № 482910', '7700123456789012', '184-290-112 45', 'г. Москва, ул. Солнечная, д. 12, кв. 34', 'Сезонный поллиноз (пыльца берёзы)'),
            ('Волкова София Дмитриевна', '03.09.2022', 2022, 'IV-МЮ № 739104', '7700987654321098', '195-841-302 18', 'г. Москва, ул. Солнечная, д. 12, кв. 34', 'Аллергических реакций не выявлено'),
        ]
        for cname, bdate, byear, cert, oms, snils, addr, allergy in demo_children_data:
            ch = ChildProfile(parent_id=demo_parent.id, birth_year=byear, blood_group=random.choice(BLOOD_GROUPS))
            ch.full_name = cname
            ch.birth_date = bdate
            ch.birth_certificate = cert
            ch.oms_policy = oms
            ch.snils = snils
            ch.home_address = addr
            ch.allergies_notes = allergy
            db.session.add(ch)
            children.append(ch)

        for p in parents:
            if p.id == demo_parent.id:
                continue
            for _ in range(random.choice([1, 2])):
                byear = random.randint(2012, 2026)
                bdt = date(byear, random.randint(1, 12), random.randint(1, 28))
                ch = ChildProfile(
                    parent_id=p.id,
                    birth_year=byear,
                    blood_group=random.choice(BLOOD_GROUPS),
                )
                ch.full_name = fake.name()
                ch.birth_date = bdt.strftime('%d.%m.%Y')
                ch.birth_certificate = f"III-МЮ № {random.randint(100000, 999999)}"
                ch.oms_policy = f"7700{random.randint(100000000000, 999999999999)}"
                ch.snils = f"{random.randint(100, 999)}-{random.randint(100, 999)}-{random.randint(100, 999)} {random.randint(10, 99)}"
                ch.home_address = fake.address().replace('\n', ', ')
                ch.allergies_notes = random.choice([
                    'Без особенностей',
                    'Пищевая аллергия на белок коровьего молока',
                    'Реакция на пенициллиновый ряд',
                    'Наблюдение у педиатра по группе здоровья II',
                ])
                db.session.add(ch)
                children.append(ch)

        db.session.commit()
        print(f"Создано {len(children)} защищённых карт несовершеннолетних")

        # 5. Электронная очередь — 3000 талонов за 2026 год
        tickets = []
        demo_doc = User.query.filter_by(email='doctor1@kidcare.ru').first()
        for idx in range(1, 3001):
            ch = random.choice(children)
            doc = demo_doc if idx <= 15 else random.choice(doctors)
            dt = fake.date_time_between(start_date=datetime(2026, 1, 1), end_date=datetime(2026, 12, 31))
            status = 'waiting' if idx <= 12 else random.choice(['completed', 'completed', 'completed', 'cancelled', 'waiting'])
            prio = 'infant' if ch.age_years < 2 else random.choice(['normal', 'normal', 'urgent'])
            prefix = 'Г' if prio == 'infant' else ('С' if prio == 'urgent' else 'П')
            t = QueueTicket(
                ticket_code=f"{prefix}-{idx:04d}",
                queue_date=dt.date(),
                cabinet=doc_cabinet_map.get(doc.id, 'Каб. 102'),
                child_id=ch.id,
                parent_id=ch.parent_id,
                doctor_id=doc.id,
                visit_reason=random.choice(VISIT_REASONS),
                priority=prio,
                status=status,
                created_at=dt,
                called_at=(dt + timedelta(minutes=12)) if status in ('called', 'in_progress', 'completed') else None,
            )
            tickets.append(t)
        db.session.bulk_save_objects(tickets)
        db.session.commit()
        print(f"Создано {len(tickets)} талонов электронной очереди (2026)")

        # 6. Прививочный сертификат — 1500 записей с ЭЦП HMAC-SHA256
        vaccinations = []
        for idx in range(1500):
            ch = children[idx % len(children)]
            doc = demo_doc if idx < 10 else random.choice(doctors)
            vname, dose = random.choice(VACCINES)
            adm_date = fake.date_between(start_date=date(2026, 1, 1), end_date=date(2026, 12, 10))
            vstatus = random.choice(['completed', 'completed', 'completed', 'planned', 'medical_exemption'])
            rec = VaccinationRecord(
                child_id=ch.id,
                doctor_id=doc.id,
                vaccine_name=vname,
                dose_number=dose,
                administered_at=adm_date,
                next_due_at=adm_date + timedelta(days=90) if vstatus == 'completed' else None,
                status=vstatus,
                created_at=datetime(2026, adm_date.month, adm_date.day, 10, 0),
            )
            rec.batch_number = f"VAC-2026-{random.randint(1000, 9999)}"
            rec.reaction_notes = (
                'Перенесена без поствакцинальных осложнений'
                if vstatus == 'completed'
                else ('Временный медотвод после ОРВИ' if vstatus == 'medical_exemption' else 'Плановая дата вакцинации')
            )
            rec.sign_record()
            vaccinations.append(rec)
        db.session.bulk_save_objects(vaccinations)
        db.session.commit()
        print(f"Создано {len(vaccinations)} записей прививочного сертификата с HMAC-SHA256 подписью")

        # 7. Вызовы врача на дом — 1000 записей за 2026 год
        visits = []
        for idx in range(1000):
            ch = random.choice(children)
            doc = demo_doc if idx < 8 else random.choice(doctors)
            vdt = fake.date_time_between(start_date=datetime(2026, 1, 1), end_date=datetime(2026, 12, 31))
            st = 'pending' if idx < 5 else random.choice(['completed', 'completed', 'assigned', 'on_the_way', 'cancelled'])
            hv = HomeVisitRequest(
                child_id=ch.id,
                parent_id=ch.parent_id,
                doctor_id=doc.id if st != 'pending' else None,
                requested_date=vdt,
                preferred_window=random.choice(['09:00–13:00', '13:00–17:00', '17:00–20:00']),
                urgency=random.choice(['routine', 'routine', 'urgent']),
                status=st,
                created_at=vdt,
            )
            hv.address = ch.home_address or 'г. Москва, ул. Парковая, д. 5, кв. 14'
            hv.symptoms = random.choice(SYMPTOMS_POOL)
            if st == 'completed':
                hv.doctor_conclusion = random.choice(CONCLUSIONS_POOL)
            visits.append(hv)
        db.session.bulk_save_objects(visits)
        db.session.commit()
        print(f"Создано {len(visits)} вызовов врача на дом (2026)")

        # 8. Отзывы о врачах — 300 записей за 2026 год
        reviews = []
        review_comments = [
            'Очень внимательный педиатр, ребёнок совсем не боялся на приёме.',
            'Быстро приехала по вызову на дом, всё подробно объяснила по лечению.',
            'Провела осмотр перед прививкой и подробно расписала график вакцинации.',
            'Грамотный специалист, аккуратное отношение к малышам.',
        ]
        for _ in range(300):
            doc = random.choice(doctors)
            par = random.choice(parents)
            rev = DoctorReview(
                doctor_id=doc.id,
                parent_id=par.id,
                rating=random.randint(4, 5),
                comment=random.choice(review_comments),
                created_at=fake.date_time_between(start_date=datetime(2026, 1, 1), end_date=datetime(2026, 12, 31)),
            )
            reviews.append(rev)
        db.session.bulk_save_objects(reviews)
        db.session.commit()
        print(f"Создано {len(reviews)} отзывов о врачах")

        # 9. Стартовые записи неизменяемого журнала аудита (Hash Chaining)
        owner = User.query.filter_by(email='owner@kidcare.ru').first()
        AuditLog.log_event(
            user_id=owner.id,
            action='SYSTEM_INIT',
            details='Инициализация ИС «Детская поликлиника KidCare» (2026): применено шифрование Fernet и ЭЦП HMAC-SHA256.',
            ip_address='127.0.0.1',
            user_agent='seed_db.py',
        )
        AuditLog.log_event(
            user_id=owner.id,
            action='SEED_COMPLETED',
            details=f'База данных наполнена: {len(users)} пользователей, {len(children)} карт детей, {len(tickets)} талонов, {len(vaccinations)} прививок, {len(visits)} вызовов на дом.',
            ip_address='127.0.0.1',
            user_agent='seed_db.py',
        )

        total = (
            len(users)
            + len(doctor_profiles)
            + len(children)
            + len(tickets)
            + len(vaccinations)
            + len(visits)
            + len(reviews)
            + 2
        )
        print(f"\nБаза данных KidCare успешно наполнена! Всего записей: {total}")


if __name__ == '__main__':
    seed_database()
