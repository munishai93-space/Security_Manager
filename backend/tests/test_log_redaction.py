import logging

import pytest

from app.core.config import Settings
from app.core.logging import REDACTED, RedactionFilter, redact

FAKE = "FAKE-NOT-A-REAL-SECRET-123"


@pytest.mark.parametrize(
    "line",
    [f"password={FAKE}", f'api_key: "{FAKE}"', f"Authorization: {FAKE}", f"token={FAKE}&x=1"],
)
def test_redact_removes_fake_secret(line):
    out = redact(line)
    assert FAKE not in out
    assert REDACTED in out


def test_filter_redacts_log_record():
    rec = logging.LogRecord("t", logging.INFO, "", 0, "login password=%s", (FAKE,), None)
    RedactionFilter().filter(rec)
    assert FAKE not in rec.getMessage()


def test_production_requires_settings():
    with pytest.raises(ValueError) as e:
        Settings(app_env="production", _env_file=None)
    assert "Missing required production settings" in str(e.value)
