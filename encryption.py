import hashlib
import hmac
from cryptography.fernet import Fernet, InvalidToken
from config import Config

# Симметричный криптопровайдер Fernet (AES-128-CBC + HMAC-SHA256)
_raw_key = Config.ENCRYPTION_KEY
if isinstance(_raw_key, str):
    _raw_key = _raw_key.encode('utf-8')
fernet = Fernet(_raw_key)

_hmac_key = Config.HMAC_INTEGRITY_KEY.encode('utf-8')


def encrypt_data(data: str):
    """Шифрует конфиденциальную строку (ПДн ребёнка, родителя, адрес, диагноз) в токен Fernet."""
    if data is not None and str(data).strip() != '':
        return fernet.encrypt(str(data).encode('utf-8')).decode('utf-8')
    return None


def decrypt_data(data: str):
    """Расшифровывает токен Fernet обратно в открытую строку."""
    if data is not None and str(data).strip() != '':
        try:
            return fernet.decrypt(str(data).encode('utf-8')).decode('utf-8')
        except (InvalidToken, Exception):
            return '[Ошибка расшифрования]'
    return None


def compute_hmac_signature(payload: str) -> str:
    """Формирует HMAC-SHA256 подпись для контроля целостности прививочных сертификатов и записей."""
    return hmac.new(_hmac_key, payload.encode('utf-8'), hashlib.sha256).hexdigest()


def verify_hmac_signature(payload: str, signature: str) -> bool:
    """Безопасно сверяет HMAC-SHA256 подпись в постоянное время."""
    if not signature:
        return False
    expected = compute_hmac_signature(payload)
    return hmac.compare_digest(expected, signature)


def mask_phone(phone: str) -> str:
    """Обезличивание телефона для ограниченных представлений (+7(999)***-**-12)."""
    if not phone:
        return 'Не указан'
    digits = ''.join(ch for ch in str(phone) if ch.isdigit())
    if len(digits) < 6:
        return '***'
    return f"+{digits[0]}({digits[1:4]})***-**-{digits[-2:]}"


def mask_document(doc_value: str) -> str:
    """Обезличивание номера полиса ОМС / свидетельства о рождении несовершеннолетнего."""
    if not doc_value:
        return 'Не указан'
    s = str(doc_value).strip()
    if len(s) <= 4:
        return '****'
    return f"{s[:2]}***{s[-2:]}"


def mask_child_initials(full_name: str) -> str:
    """Обезличенные инициалы несовершеннолетнего для общих списков (напр. «А. М.»)."""
    if not full_name:
        return 'Пациент'
    parts = [p.strip() for p in str(full_name).split() if p.strip()]
    if len(parts) >= 2:
        return f"{parts[1][0]}. {parts[0][0]}."
    return f"{parts[0][0]}."
