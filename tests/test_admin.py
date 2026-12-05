import json
import os
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory

import pytest
from fastapi.testclient import TestClient

from app.admin import MAX_REQUEST
from app.cli import exchange, main
from app.main import create_app
from app.state import VaultState


PASSWORD = "test-master-password-128"
VALUE = "test-control-value-for-admin"
GATEWAY = "172.30.251.2"
SECRET_PATH = "/v1/secrets/DB_PASSWORD"
SHOP = {"X-CSM-Service-ID": "shop-client"}


@pytest.fixture
def paths():
    with TemporaryDirectory(prefix="csm-admin-") as directory:
        root = Path(directory)
        yield root / "vault.db", root / "private" / "admin.sock"


@pytest.fixture
def running(paths):
    database, path = paths
    app = create_app(VaultState(database), trusted_gateway_ip=GATEWAY, admin_socket_path=path)
    with TestClient(app, client=(GATEWAY, 50000)) as http:
        yield path, http


def call(path, op, **options):
    return exchange(str(path), {"op": op, **options})


def good(path, op, **options):
    reply = call(path, op, **options)
    assert reply["ok"]
    return reply["result"]


def unlock(path):
    assert good(path, "initialize", password=PASSWORD) == {"status": "SEALED"}
    assert good(path, "unseal", password=PASSWORD) == {"status": "UNSEALED"}


def test_initialize_unseal_seal_use_live_vault(running):
    path, http = running
    assert good(path, "status") == {"status": "UNINITIALIZED"}
    assert good(path, "initialize", password=PASSWORD) == {"status": "SEALED"}
    assert call(path, "initialize", password="different-long-password") == {"ok": False, "error": "conflict"}
    assert call(path, "unseal", password="incorrect-long-password") == {"ok": False, "error": "invalid_password"}
    assert http.get("/health/ready").status_code == 503
    assert good(path, "unseal", password=PASSWORD) == {"status": "UNSEALED"}
    assert http.get("/health/ready").status_code == 200
    assert good(path, "seal") == {"status": "SEALED"}
    assert http.get("/health/ready").status_code == 503


def test_cli_operations_apply_to_the_client_route_and_audit(running):
    path, http = running
    unlock(path)
    assert good(path, "secret.create", name="DB_PASSWORD", value=VALUE)["version"] == 1
    good(path, "service.register", service_id="shop-client")
    assert good(path, "service.list") == [{"service_id": "shop-client"}]
    assert http.get(SECRET_PATH, headers=SHOP).status_code == 403
    good(path, "policy.grant", service_id="shop-client", name="DB_PASSWORD")
    policy = {"service_id": "shop-client", "secret_name": "DB_PASSWORD", "action": "read"}
    assert good(path, "policy.list") == [policy]
    assert http.get(SECRET_PATH, headers=SHOP).json() == {"name": "DB_PASSWORD", "version": 1, "value": VALUE}
    [latest] = good(path, "audit.list", limit=1)
    assert latest["service_id"] == "shop-client" and latest["result"] == "allowed"
    assert VALUE not in str(latest) and PASSWORD not in str(latest)
    good(path, "policy.revoke", service_id="shop-client", name="DB_PASSWORD")
    assert http.get(SECRET_PATH, headers=SHOP).status_code == 403
    good(path, "policy.grant", service_id="shop-client", name="DB_PASSWORD")
    assert good(path, "secret.update", name="DB_PASSWORD", value=VALUE + "-v2")["version"] == 2
    [metadata] = good(path, "secret.list")
    assert set(metadata) == {"name", "version", "created_at"} and metadata["version"] == 2
    assert http.get(SECRET_PATH, headers=SHOP).json()["value"] == VALUE + "-v2"
    assert call(path, "secret.delete", name="DB_PASSWORD")["error"] == "invalid_request"
    good(path, "seal")
    assert http.get(SECRET_PATH, headers=SHOP).status_code == 503
    assert call(path, "secret.list")["error"] == "vault_closed"
    assert call(path, "secret.update", name="DB_PASSWORD", value=VALUE)["error"] == "vault_closed"
    good(path, "unseal", password=PASSWORD)
    good(path, "secret.delete", name="DB_PASSWORD", confirm=True)
    assert good(path, "secret.list") == [] and good(path, "policy.list") == []
    assert http.get(SECRET_PATH, headers=SHOP).status_code == 403


@pytest.mark.parametrize("request_bytes", [
    b"not-json\n", b'{"op":"status","op":"seal"}\n', b'{"op":"status","extra":true}\n',
    b'{"op":"secret.list","value":"unexpected"}\n', b'{"op":"unsupported"}\n',
    b'{"op":"audit.list","limit":101}\n', b'{"op":"audit.list","limit":true}\n',
    b"x" * MAX_REQUEST + b"\n",
])
def test_socket_rejects_invalid_frames_without_disclosing_data(running, request_bytes):
    path, _ = running
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(3)
        conn.connect(str(path))
        conn.sendall(request_bytes)
        with conn.makefile("rb") as stream:
            assert json.loads(stream.readline()) == {"ok": False, "error": "invalid_request"}
    assert good(path, "status") == {"status": "UNINITIALIZED"}


def test_socket_permissions_and_cleanup(paths):
    database, path = paths
    with TestClient(create_app(VaultState(database), admin_socket_path=path)):
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert path.stat().st_uid == os.geteuid()
        assert path.is_socket()
    assert not path.exists()


def test_stale_socket_is_replaced(paths):
    database, path = paths
    path.parent.mkdir(mode=0o700)
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(str(path))
    with TestClient(create_app(VaultState(database), admin_socket_path=path)):
        assert good(path, "status") == {"status": "UNINITIALIZED"}


def test_startup_refuses_symlink_without_modifying_target(paths):
    database, path = paths
    path.parent.mkdir(mode=0o700)
    target = path.parent / "sentinel"
    target.write_text("unchanged")
    path.symlink_to(target)
    with pytest.raises(RuntimeError, match="unsafe admin socket path"):
        with TestClient(create_app(VaultState(database), admin_socket_path=path)):
            pytest.fail("Unsafe socket path was accepted")
    assert path.is_symlink() and target.read_text() == "unchanged"


def test_active_socket_survives_second_start(paths):
    database, path = paths
    with TestClient(create_app(VaultState(database), admin_socket_path=path)):
        with pytest.raises(BlockingIOError):
            with TestClient(create_app(VaultState(database), admin_socket_path=path)):
                pytest.fail("Second server replaced active socket")
        assert good(path, "status") == {"status": "UNINITIALIZED"}


def test_cli_status_and_disconnected_error(paths, running, monkeypatch, capsys):
    path, _ = running
    monkeypatch.setenv("CSM_ADMIN_SOCKET", str(path))
    assert main(["status"]) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "UNINITIALIZED"}
    monkeypatch.setenv("CSM_ADMIN_SOCKET", str(path.parent / "absent.sock"))
    assert main(["status"]) == 1
    assert "Не удалось подключиться" in capsys.readouterr().err


def test_cli_rejects_non_tty_and_password_arguments(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert main(["initialize"]) == 1
    assert "интерактивный терминал" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main(["initialize", "--password", PASSWORD])
    assert exc.value.code != 0
    assert PASSWORD not in capsys.readouterr().err


@pytest.mark.parametrize("endpoint", ["/admin/initialize", "/admin/seal", "/admin/secrets", "/admin/policies"])
def test_administration_not_registered_as_http(running, endpoint):
    _, http = running
    assert http.post(endpoint).status_code == 404
