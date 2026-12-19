from unittest.mock import MagicMock, patch

from hath.config import Config, replace_config
from hath.lifecycle import notify_client_start, resolve_listen_port


def test_resolve_listen_port_uses_server_port():
    cfg = replace_config(Config(override_port=False, hath_port=8443, server={'port': 443}))
    assert resolve_listen_port(cfg) == 443


def test_resolve_listen_port_uses_override():
    cfg = replace_config(Config(override_port=True, hath_port=8443, server={'port': 443}))
    assert resolve_listen_port(cfg) == 8443


def test_client_start_logs_fail_code_and_body(caplog):
    result = MagicMock(ok=False, fail_code="FAIL_CONNECT_TEST", body_text="could not reach client")
    with patch("hath.lifecycle.call_rpc", return_value=result):
        assert notify_client_start() is False
    text = caplog.text
    assert "fail_code=FAIL_CONNECT_TEST" in text
    assert "body=could not reach client" in text
