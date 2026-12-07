import re
from secrets import token_hex

import pytest
from fastapi.testclient import TestClient

from admin_web.auth import authenticate, read_verifier, write_verifier
from admin_web.main import create_app
from admin_web.manager_client import ManagerClient, ManagerError
from admin_web.sessions import AUTH_IDLE, COOKIE, Sessions
from admin_web.web_security import HEADERS
from app.access import AccessService
from app.admin import AdminCommands
from app.state import VaultState


ORIGIN = "https://localhost:8444"
HEAD = {"Origin": ORIGIN}
CSRF = re.compile(r'name="csrf" value="([A-Za-z0-9_-]+)"')


class FixtureManager(ManagerClient):
    def __init__(self, path):
        self.vault = VaultState(path)
        self.commands = AdminCommands(AccessService(self.vault))
        self.available = True

    def call(self, operation, **fields):
        if not self.available:
            raise ManagerError("unavailable")
        result = self.commands.execute({"op": operation, **fields})
        if not result["ok"]:
            raise ManagerError(result["error"])
        return result["result"]


@pytest.fixture
def panel(tmp_path):
    credentials = tmp_path / "admin.json"
    password = token_hex(16)
    write_verifier(credentials, password)
    manager = FixtureManager(tmp_path / "vault.db")
    now = [0]
    with TestClient(create_app(manager=manager, credential_path=credentials, clock=lambda: now[0]),
                    base_url=ORIGIN, follow_redirects=False) as client:
        yield client, manager, credentials, password, now


def csrf(client, path):
    response = client.get(path)
    assert response.status_code == 200
    return CSRF.search(response.text)[1]


def login(client, password, username="admin"):
    return client.post("/login", headers=HEAD,
                       data={"username": username, "password": password, "csrf": csrf(client, "/login")})


def mutate(client, path, **fields):
    return client.post(path, headers=HEAD,
                       data={"csrf": csrf(client, path.rsplit("/", 1)[0]), **fields},
                       follow_redirects=True)


def open_vault(client, password):
    assert mutate(client, "/vault/initialize", password=password, confirmation=password).status_code == 200
    assert mutate(client, "/vault/unseal", password=password).status_code == 200


def test_login_logout_rotates_token_and_enforces_cookie_flags(panel):
    client, _, _, password, _ = panel
    challenge = csrf(client, "/login")
    guest = client.cookies[COOKIE]
    assert client.get("/favicon.ico", follow_redirects=True).status_code == 200
    assert client.cookies[COOKIE] == guest
    response = client.post("/login", headers=HEAD,
                           data={"username": "admin", "password": password, "csrf": challenge})
    assert response.status_code == 303
    assert client.cookies[COOKIE] != guest
    header = response.headers["Set-Cookie"]
    assert all(flag in header for flag in ("Secure", "HttpOnly", "SameSite=strict", "Path=/"))
    assert "Domain=" not in header and password not in response.text
    active = client.cookies[COOKIE]
    assert client.get("/").status_code == 200
    assert client.post("/logout", headers=HEAD, data={"csrf": csrf(client, "/")}).status_code == 303
    client.cookies.set(COOKIE, active, domain="localhost.local", path="/")
    assert client.get("/").status_code == 303


def test_login_errors_are_uniform_and_rate_limited(panel):
    client, _, _, password, now = panel
    wrong = token_hex(16)
    response = login(client, wrong)
    assert response.status_code == 401 and wrong not in response.text
    assert login(client, password, "unknown").status_code == 401
    for _ in range(3):
        assert login(client, wrong).status_code == 401
    assert login(client, password).status_code == 429
    now[0] += 60
    assert login(client, password).status_code == 303


def test_all_admin_pages_and_actions_require_a_session(panel):
    client = panel[0]
    for path in ("/", "/secrets", "/services", "/policies", "/audit", "/vault"):
        assert client.get(path).headers["Location"] == "/login"
    for path in ("/vault/initialize", "/secrets/create", "/policies/grant"):
        assert client.post(path, headers=HEAD, data={"csrf": "unknown"}).status_code == 401


def test_csrf_origin_host_content_and_methods(panel):
    client, manager, _, password, _ = panel
    assert client.post("/login", headers=HEAD, data={"username": "admin", "password": password}).status_code == 403
    assert login(client, password).status_code == 303
    token = csrf(client, "/vault")
    route = "/vault/initialize"
    fields = {"csrf": token, "password": password, "confirmation": password}
    for headers in ({}, {"Origin": "https://other.invalid"}, {**HEAD, "Host": "other.invalid"},
                    {"Origin": "null"}, {"Origin": "https://127.0.0.1:8444"}):
        assert client.post(route, headers=headers, data=fields).status_code == 403
    assert client.get("/vault", headers={"Host": "other.invalid"}).status_code == 403
    assert client.post(route, headers=HEAD, data={**fields, "csrf": "wrong"}).status_code == 403
    assert client.post(route, headers=HEAD, data={k: v for k, v in fields.items() if k != "csrf"}).status_code == 403
    assert client.post(route, headers=HEAD, json=fields).status_code == 415
    assert client.post(route, headers={**HEAD, "Content-Type": "application/x-www-form-urlencoded"},
                       content=b"v=" + b"x" * 65536).status_code == 413
    assert client.post(route, headers={**HEAD, "Content-Type": "application/x-www-form-urlencoded"},
                       content=f"csrf={token}&csrf={token}").status_code == 403
    assert client.get(route).status_code in {404, 405}
    assert manager.status() == "UNINITIALIZED"
    assert dict(client.get("/").headers)["cache-control"] == "no-store"
    for name, value in HEADERS.items():
        assert client.get("/").headers[name] == value


def test_idle_expiration_reset_and_verifier_storage(panel):
    client, _, credentials, password, now = panel
    assert login(client, password).status_code == 303
    now[0] += AUTH_IDLE
    assert client.get("/audit").status_code == 303
    assert login(client, password).status_code == 303
    new_password = token_hex(16)
    old = read_verifier(credentials)
    assert old is not None
    with pytest.raises(ValueError):
        write_verifier(credentials, new_password)
    write_verifier(credentials, new_password, replace=True)
    new = read_verifier(credentials)
    assert old.salt != new.salt and old.revision != new.revision
    assert credentials.stat().st_mode & 0o777 == 0o600
    assert new_password not in credentials.read_text()
    assert client.get("/").status_code == 303
    assert login(client, password).status_code == 401
    assert login(client, new_password).status_code == 303
    assert authenticate(new, "admin", new_password)


def test_anonymous_and_authenticated_absolute_expiration():
    current = [0]
    sessions = Sessions(clock=lambda: current[0])
    token, guest = sessions.anonymous()
    current[0] = guest.expires
    assert sessions.promote(token, guest.csrf, "revision") is None
    token, guest = sessions.anonymous()
    token, active = sessions.promote(token, guest.csrf, "revision")
    for tick in range(current[0], int(active.expires), 60):
        current[0] = tick
        assert sessions.find(token, revision="revision") is not None
    current[0] = active.expires
    assert sessions.find(token, revision="revision") is None


def test_real_admin_commands_and_metadata_round_trip(panel):
    client, manager, _, password, _ = panel
    master, first, second = (token_hex(16) for _ in range(3))
    assert login(client, password).status_code == 303
    assert "UNINITIALIZED" in client.get("/vault").text
    response = mutate(client, "/vault/initialize", password=master, confirmation=master)
    assert "SEALED" in response.text and master not in response.text
    failure = mutate(client, "/vault/unseal", password=first)
    assert failure.status_code == 400 and first not in failure.text
    assert mutate(client, "/vault/unseal", password=master).status_code == 200
    assert manager.status() == "UNSEALED"
    assert mutate(client, "/services/register", service_id="shop-client").status_code == 200
    assert mutate(client, "/secrets/create", name="DB_PASSWORD", value=first, confirm="yes").status_code == 200
    response = mutate(client, "/secrets/update", name="DB_PASSWORD", value=second)
    assert response.status_code == 200 and first not in response.text and second not in response.text
    assert manager.call("secret.list")[0]["version"] == 2
    assert mutate(client, "/policies/grant", name="MISSING", service_id="shop-client").status_code == 400
    assert mutate(client, "/policies/grant", name="DB_PASSWORD", service_id="shop-client").status_code == 200
    assert "DB_PASSWORD" in client.get("/services").text
    assert manager.commands.access.read("shop-client", "DB_PASSWORD", "request-test") == second
    assert "request-test" in client.get("/audit?result=allowed&service=shop-client&limit=10").text
    assert "request-test" not in client.get("/audit?result=denied").text
    assert mutate(client, "/policies/revoke", name="DB_PASSWORD", service_id="shop-client", confirm="yes").status_code == 200
    assert manager.call("policy.list") == []
    assert mutate(client, "/secrets/delete", name="DB_PASSWORD").status_code == 400
    assert mutate(client, "/secrets/delete", name="DB_PASSWORD", confirm="yes").status_code == 200
    assert manager.call("secret.list") == []
    assert mutate(client, "/vault/seal", confirm="yes").status_code == 200
    assert manager.status() == "SEALED"
    manager.available = False
    assert "Manager недоступен" in client.get("/vault").text


def test_sensitive_values_not_rendered_and_unseal_rate_limited(panel):
    client, manager, _, password, now = panel
    master, marker = token_hex(16), token_hex(16)
    assert login(client, password).status_code == 303
    open_vault(client, master)
    response = mutate(client, "/secrets/create", name="bad name", value=marker, confirm="yes")
    assert response.status_code == 400 and marker not in response.text and marker not in str(response.url)
    markup = "<em>не разметка</em>"
    response = client.get("/secrets", params={"q": markup})
    assert "&lt;em&gt;не разметка&lt;/em&gt;" in response.text
    assert markup not in response.text
    assert mutate(client, "/vault/seal", confirm="yes").status_code == 200
    # One successful Unseal and four rejected ones consume this window.
    for _ in range(4):
        assert mutate(client, "/vault/unseal", password=marker).status_code == 400
    assert mutate(client, "/vault/unseal", password=master).status_code == 429
    assert manager.status() == "SEALED"
    now[0] += 60
    assert mutate(client, "/vault/unseal", password=master).status_code == 200
