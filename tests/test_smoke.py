from config import get_criteria
from security import InputSanitizer


def test_criteria_fallback():
    criteria = get_criteria("unknown procedure")
    assert "criteria" in criteria


def test_sanitizer_basic():
    sanitizer = InputSanitizer()
    pid, proc = sanitizer.sanitize_all("1234", "Lumbar MRI")
    assert pid == "1234"
    assert "MRI" in proc
