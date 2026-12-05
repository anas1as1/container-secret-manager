import errno
import json
import os
from pathlib import Path
import ssl
import stat
from unittest.mock import Mock

import pytest

from client import delivery, fetch_secret
from client.delivery import DeliveryError
from client.fetch_secret import Config


VALUE = "Тестовое значение\nбез изменений"
NAME = "DB_PASSWORD"


def response(**overrides):
    return json.dumps({"name": NAME, "value": VALUE, "version": 3, **overrides}).encode()


def test_response_preserves_value_and_version():
    assert fetch_secret.parse_response(response(), NAME) == (VALUE.encode(), 3)


@pytest.mark.parametrize("body", [
    b"invalid json", b'{"value":"missing fields"}',
    b'{"name":"DB_PASSWORD","value":"x","value":"y","version":1}',
    response(version=True), response(version=0), response(version=2**63), response(version="1"),
    response(name="OTHER_SECRET"), response(value=None), response(value=""),
    response(value="x" * (delivery.MAX_VALUE + 1)), b" " * (fetch_secret.MAX_RESPONSE + 1),
])
def test_refuses_invalid_or_excessive_response(body):
    with pytest.raises(DeliveryError) as error:
        fetch_secret.parse_response(body, NAME)
    assert VALUE not in str(error.value)


@pytest.fixture
def fake_https(monkeypatch):
    context = Mock()
    connection = Mock()
    http_response = Mock()
    http_response.status = 200
    http_response.read.return_value = response()
    http_response.__enter__ = Mock(return_value=http_response)
    http_response.__exit__ = Mock(return_value=False)
    connection.getresponse.return_value = http_response
    monkeypatch.setattr(ssl, "create_default_context", Mock(return_value=context))
    monkeypatch.setattr(fetch_secret.http.client, "HTTPSConnection", Mock(return_value=connection))
    monkeypatch.setattr(fetch_secret.time, "sleep", Mock())
    return connection, http_response


def test_configures_timeouts_and_requests_only_the_secret_path(fake_https):
    connection, result = fake_https
    assert fetch_secret.fetch_secret(Config()) == (VALUE.encode(), 3)
    fetch_secret.http.client.HTTPSConnection.assert_called_once()
    assert fetch_secret.http.client.HTTPSConnection.call_args.args == ("gateway", 8443)
    assert fetch_secret.http.client.HTTPSConnection.call_args.kwargs["timeout"] == 3
    connection.sock.settimeout.assert_called_once_with(5)
    connection.request.assert_called_once_with("GET", "/v1/secrets/DB_PASSWORD", headers={"Accept": "application/json"})
    result.read.assert_called_once_with(fetch_secret.MAX_RESPONSE + 1)


@pytest.mark.parametrize(("status", "calls"), [(403, 1), (503, 2), (302, 1)])
def test_retries_only_temporary_http_errors(fake_https, status, calls):
    connection, result = fake_https
    result.status = status
    with pytest.raises(DeliveryError, match=str(status)):
        fetch_secret.fetch_secret(Config())
    assert connection.connect.call_count == calls
    result.read.assert_not_called()


@pytest.mark.parametrize(("failure", "calls", "message"), [
    (TimeoutError, 2, "тайм-аут"),
    (ssl.SSLCertVerificationError, 1, "TLS"),
])
def test_limits_network_retries_and_never_retries_tls(fake_https, failure, calls, message):
    connection, _ = fake_https
    connection.connect.side_effect = failure(VALUE)
    with pytest.raises(DeliveryError, match=message) as error:
        fetch_secret.fetch_secret(Config())
    assert VALUE not in str(error.value)
    assert connection.close.call_count == calls


def test_rejects_bad_config_before_connection(fake_https):
    with pytest.raises(DeliveryError, match="HTTPS"):
        fetch_secret.fetch_secret(Config(gateway="http://gateway"))
    with pytest.raises(DeliveryError, match="имя"):
        fetch_secret.fetch_secret(Config(name="../wrong"))
    fake_https[0].connect.assert_not_called()


@pytest.fixture
def private_directory(tmp_path):
    tmp_path.chmod(0o700)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield tmp_path, fd
    finally:
        os.close(fd)


def test_atomic_replace_keeps_old_open_file_and_preserves_exact_bytes(private_directory):
    path, fd = private_directory
    destination = path / "db_password"
    delivery.replace_secret(fd, destination.name, VALUE.encode())
    with destination.open("rb") as previous:
        delivery.replace_secret(fd, destination.name, b"new\n")
        assert previous.read() == VALUE.encode()
        assert destination.read_bytes() == b"new\n"
    info = destination.stat()
    assert stat.S_IMODE(info.st_mode) == 0o600
    assert (info.st_uid, info.st_gid) == (os.geteuid(), os.getegid())
    assert list(path.iterdir()) == [destination]


def test_non_tmpfs_rejected_before_fetch(private_directory, monkeypatch, capsys):
    path, _ = private_directory
    monkeypatch.setenv("CSM_SECRET_FILE", str(path / "db_password"))
    fetch = Mock()
    monkeypatch.setattr(fetch_secret, "fetch_secret", fetch)
    assert fetch_secret.main() == 1
    assert "tmpfs" in capsys.readouterr().err
    assert not list(path.iterdir())
    fetch.assert_not_called()


def test_refuses_symlink_and_insecure_target(private_directory):
    path, fd = private_directory
    target = path / "target"
    target.write_bytes(b"untouched")
    target.chmod(0o644)
    (path / "db_password").symlink_to(target)
    for name in ("db_password", "target"):
        with pytest.raises(DeliveryError):
            delivery.replace_secret(fd, name, VALUE.encode())
    assert target.read_bytes() == b"untouched"


def test_failed_replace_leaves_previous_file_and_cleans_temporary(private_directory, monkeypatch):
    path, fd = private_directory
    target = path / "db_password"
    delivery.replace_secret(fd, target.name, b"previous")
    monkeypatch.setattr(os, "replace", Mock(side_effect=OSError(errno.ENOSPC, "full")))
    with pytest.raises(OSError):
        delivery.replace_secret(fd, target.name, VALUE.encode())
    assert target.read_bytes() == b"previous"
    assert list(path.iterdir()) == [target]


@pytest.mark.parametrize("failure", ["fetch", "write"])
def test_demo_does_not_run_on_failure_or_use_stale_value(private_directory, monkeypatch, capsys, failure):
    path, fd = private_directory
    target = path / "db_password"
    delivery.replace_secret(fd, target.name, b"previous")
    monkeypatch.setenv("CSM_SECRET_FILE", str(target))
    monkeypatch.setattr(delivery, "verify_mount", Mock())  # Real mounts are tested in Docker.
    demo = Mock()
    monkeypatch.setattr(fetch_secret.demo_app, "run", demo)
    if failure == "fetch":
        monkeypatch.setattr(fetch_secret, "fetch_secret", Mock(side_effect=DeliveryError("HTTP 403")))
    else:
        monkeypatch.setattr(fetch_secret, "fetch_secret", Mock(return_value=(VALUE.encode(), 1)))
        monkeypatch.setattr(os, "replace", Mock(side_effect=OSError(VALUE)))
    assert fetch_secret.main() == 1
    demo.assert_not_called()
    assert target.read_bytes() == b"previous"
    output = capsys.readouterr()
    assert VALUE not in output.out + output.err


def test_demo_reads_created_file_without_printing_value(private_directory, capsys):
    _, fd = private_directory
    delivery.replace_secret(fd, "db_password", VALUE.encode())
    fetch_secret.demo_app.run(fd, "db_password")
    found = capsys.readouterr()
    assert "прочитало" in found.out
    assert VALUE not in found.out + found.err
