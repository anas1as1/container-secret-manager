import sqlite3
from contextlib import closing

import pytest
from fastapi.responses import JSONResponse

from app.access import AccessService
from app.admin import MAX_REQUEST, AdminCommands, frame
from app.database import connect_db, get_secret, init_db
from app.secrets import MAX_SECRET_BYTES, SecretSizeError
from app.state import VaultState
from client.delivery import MAX_VALUE
from client.fetch_secret import MAX_RESPONSE, parse_response


@pytest.fixture(scope="module")
def access(tmp_path_factory):
    vault = VaultState(tmp_path_factory.mktemp("review") / "manager.db")
    vault.initialize("test-only-master-password")
    vault.unseal("test-only-master-password")
    return AccessService(vault)


@pytest.mark.parametrize("value", ["a" * 8192, "я" * 4096, '\x00' * 8192, '\\"' * 4096])
def test_boundary_survives_admin_and_client_serialization(access, value):
    assert MAX_SECRET_BYTES == MAX_VALUE == len(value.encode("utf-8"))
    name = "Boundary"
    commands = AdminCommands(access)
    request = {"op": "secret.create", "name": name, "value": value}
    assert len(frame(request)) <= MAX_REQUEST
    result = commands.execute(request)
    assert result["ok"] and "value" not in result["result"]
    response = JSONResponse({"name": name, "value": access.secrets.get(name), "version": 1})
    assert len(response.body) <= MAX_RESPONSE
    assert parse_response(response.body, name) == (value.encode(), 1)
    access.secrets.delete(name)


@pytest.mark.parametrize("value", ["", "a" * 8193, "я" * 4096 + "a"])
def test_invalid_size_leaves_no_partial_record_or_new_version(access, value):
    commands = AdminCommands(access)
    name = "InvalidSize"
    path = access.vault.db_path
    assert commands.execute({"op": "secret.create", "name": name, "value": value}) == {
        "ok": False, "error": "invalid_secret_size",
    }
    assert get_secret(path, name) is None
    access.secrets.create(name, "existing")
    with pytest.raises(SecretSizeError):
        access.secrets.update(name, value)
    assert get_secret(path, name, 2) is None
    assert access.secrets.get_versioned(name).version == 1
    access.secrets.delete(name)


def test_legacy_value_stays_stored_and_can_be_replaced(access, monkeypatch):
    name = "Legacy"
    value = "a" * 8193
    with monkeypatch.context() as legacy:
        legacy.setattr("app.secrets.MAX_SECRET_BYTES", 8193)
        access.secrets.create(name, value)
    access.register_service("legacy-test")
    access.grant_read("legacy-test", name)
    with pytest.raises(SecretSizeError):
        access.read("legacy-test", name, "read-legacy")
    assert access.list_audit(1)[0]["reason"] == "size_limit"
    assert access.secrets.get(name, 1) == value
    assert access.secrets.update(name, "replacement").version == 2
    assert access.read("legacy-test", name, "read-new") == "replacement"
    assert access.secrets.get(name, 1) == value


def test_policy_requires_existing_service_in_storage_and_service(access):
    access.secrets.create("PolicyTarget", "test")
    with pytest.raises(ValueError):
        access.grant_read("unknown", "PolicyTarget")
    with connect_db(access.vault.db_path) as conn:
        assert conn.execute("PRAGMA foreign_keys").fetchone() == (1,)
        with pytest.raises(sqlite3.IntegrityError), conn:
            conn.execute("INSERT INTO access_policies VALUES ('unknown', 'PolicyTarget', 'read')")
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT COUNT(*) FROM access_policies WHERE service_id='unknown'").fetchone() == (0,)


def test_foreign_key_check_reports_legacy_orphans_without_removing_them(tmp_path):
    path = tmp_path / "legacy.db"
    init_db(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("INSERT INTO access_policies VALUES ('orphan', 'Legacy', 'read')")
    init_db(path)
    with connect_db(path) as conn:
        assert len(conn.execute("PRAGMA foreign_key_check").fetchall()) == 1
        assert conn.execute("SELECT service_id FROM access_policies").fetchall() == [("orphan",)]
