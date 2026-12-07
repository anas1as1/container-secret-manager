"""Use the real HTTPS panel and CLI against a disposable Manager and PostgreSQL."""

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
from http.cookies import SimpleCookie
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

import postgres_demo_docker as demo


PROJECT = "csm-admin-web-test"
PORT = int(os.getenv("CSM_TEST_WEB_PORT", "18444"))
CSRF = re.compile(rb'name="csrf" value="([A-Za-z0-9_-]+)"')
COOKIE = "__Host-csm-admin"
WEB = "admin-web"


class Browser:
    def __init__(self, ca, host="localhost"):
        self.host = host
        self.origin = f"https://{host}:{PORT}"
        self.context = ssl.create_default_context(cafile=str(ca))
        self.cookie = ""

    def request(self, path, *, fields=None, headers=None, status=200):
        extra = {"Cookie": self.cookie}
        if fields is not None:
            extra.update({"Origin": self.origin, "Content-Type": "application/x-www-form-urlencoded"})
        extra.update(headers or {})
        connection = http.client.HTTPSConnection(self.host, PORT, context=self.context, timeout=8)
        try:
            connection.request("POST" if fields is not None else "GET", path,
                               body=urlencode(fields) if fields is not None else None, headers=extra)
            response = connection.getresponse()
            body = response.read()
            self.headers = dict(response.getheaders())
            cookie = SimpleCookie(self.headers.get("set-cookie", self.headers.get("Set-Cookie", "")))
            if COOKIE in cookie:
                self.cookie = f"{COOKIE}={cookie[COOKIE].value}" if cookie[COOKIE].value else ""
            demo.require(response.status == status, f"{path} returned {response.status}, expected {status}")
            demo.require(response.getheader("Cache-Control") == "no-store", f"No cache protection on {path}")
            return body
        finally:
            connection.close()

    def csrf(self, path):
        return CSRF.search(self.request(path))[1].decode()

    def post(self, path, *, status=303, **fields):
        parent = path.rsplit("/", 1)[0] or "/"
        form = {"csrf": self.csrf("/login" if path == "/login" else parent), **fields}
        return self.request(path, fields=form, status=status)

    def login(self, password, *, status=303):
        return self.post("/login", status=status, username="admin", password=password.decode())


def credentials(operation, password, markers):
    command = (*demo.COMPOSE, "exec", WEB, "python", "-m", "admin_web.credentials", operation)
    answers = (("Пароль веб-панели: ", password), ("Повтори пароль веб-панели: ", password))
    code, output = demo.interactive(command, answers, env=demo.ENV)
    demo.require(code == 0, f"Web credential command failed: {operation}")
    demo.check_bytes(output, markers, "credential command")


def network_checks(web):
    info = demo.metadata(web)
    bindings = info["HostConfig"]["PortBindings"]
    demo.require(bindings == {"8444/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}]},
                 "Web panel port is not restricted to loopback")
    demo.require(set(info["NetworkSettings"]["Networks"]) == {f"{PROJECT}_admin-ingress"},
                 "Web panel shares a client or Manager network")
    web_ip = info["NetworkSettings"]["Networks"][f"{PROJECT}_admin-ingress"]["IPAddress"]
    mounts = {mount["Destination"]: mount for mount in info["Mounts"]}
    demo.require(set(mounts) == {"/tls/admin-web.crt", "/tls/admin-web.key", "/run/csm-admin", "/var/lib/csm-web"},
                 "Unexpected web panel mounts")
    demo.require(all(not mounts[path]["RW"] for path in ("/tls/admin-web.crt", "/tls/admin-web.key", "/run/csm-admin")),
                 "TLS files or socket mount are writable in the panel")
    demo.require(not info["HostConfig"]["Privileged"] and info["HostConfig"]["ReadonlyRootfs"]
                 and info["HostConfig"]["CapDrop"] == ["ALL"], "Panel container privileges")
    demo.require(demo.stack("exec", "-T", WEB, "stat", "-c", "%a %u", "/run/csm-admin",
                            "/run/csm-admin/admin.sock", "/var/lib/csm-web",
                            "/var/lib/csm-web/admin.json").stdout.splitlines()
                 == [b"700 10001", b"600 10001", b"700 10001", b"600 10001"], "Wrong socket or verifier modes")
    probe = """
import errno, http.client, os, socket, ssl, sys
assert not os.path.exists('/run/csm-admin/admin.sock')
try:
    socket.getaddrinfo('admin-web', 8444)
except socket.gaierror:
    pass
else:
    raise RuntimeError('Web panel resolved from a client network')
try:
    with socket.create_connection((sys.argv[1], 8444), timeout=2):
        raise RuntimeError('Direct connection to the admin panel from a client network')
except TimeoutError:
    pass
except OSError as exc:
    assert exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED}
ctx = ssl.create_default_context(cafile='/pki/ca.crt')
ctx.load_cert_chain('/pki/client.crt', '/pki/client.key')
conn = http.client.HTTPSConnection('gateway', 8443, context=ctx, timeout=5)
for path in ('/login', '/vault', '/admin/unseal'):
    conn.request('GET', path)
    response = conn.getresponse()
    assert response.status == 404
    response.read()
conn.close()
"""
    for service in (demo.AUTHORIZED, demo.UNAUTHORIZED):
        demo.stack("run", "--rm", "-T", "--no-deps", "--entrypoint", "python", service, "-c", probe, web_ip)
    for service in ("gateway", demo.POSTGRES):
        demo.stack("exec", "-T", service, "test", "!", "-S", "/run/csm-admin/admin.sock")
    print("S09–S11 PASS: socket, the client Gateway and loopback ingress are isolated.")


def tls_checks(ca):
    Browser(ca, host="127.0.0.1").request("/login")
    try:
        with socket.create_connection(("localhost", PORT), timeout=5) as conn:
            with ssl.create_default_context(cafile=str(ca)).wrap_socket(conn, server_hostname="different.invalid"):
                raise RuntimeError("Unexpected success for wrong TLS server name")
    except ssl.SSLCertVerificationError:
        pass
    try:
        with socket.create_connection(("localhost", PORT), timeout=5) as conn:
            with ssl.create_default_context().wrap_socket(conn, server_hostname="localhost"):
                raise RuntimeError("Unexpected trust without the test CA")
    except ssl.SSLCertVerificationError:
        pass
    print("S12 PASS: admin SANs verified; wrong hostname and untrusted CA rejected.")


def browser_check(directory, ca, password, master):
    # Optional local Windows browser smoke test. The browser only sees disposable credentials.
    runner = os.getenv("CSM_WEB_BROWSER_RUNNER")
    node = os.getenv("CSM_WEB_BROWSER_NODE")
    if not runner or not node:
        return
    spki = demo.run("openssl", "x509", "-pubkey", "-noout",
                    "-in", str(ca.parent / "admin/admin-web.crt")).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=spki,
                         capture_output=True, check=True).stdout
    config = {"url": f"https://localhost:{PORT}", "password": password.decode(), "master": master.decode(),
              "trusted_ca": ca.read_text(),
              "pinned_key": base64.b64encode(hashlib.sha256(der).digest()).decode(),
              "screenshots": os.getenv("CSM_WEB_BROWSER_OUTPUT", "")}
    result = subprocess.run([node, runner], input=json.dumps(config).encode(),
                            capture_output=True, timeout=150)
    demo.check_bytes(result.stdout + result.stderr, (password, master), "browser test transcript")
    if result.returncode:
        raise RuntimeError(f"Windows browser checks exited {result.returncode} ({result.stderr.decode(errors='replace')[-1600:]})")
    print(result.stdout.decode().strip())


def verify(directory):
    demo.PROJECT = PROJECT
    demo.COMPOSE = ("docker", "compose", "-p", PROJECT, "-f", "compose.admin.yaml")
    pki = directory / "local/pki"
    demo.ENV.update(CSM_PKI_DIR=str(pki), CSM_WEB_PORT=str(PORT), CSM_WEB_TLS_GID=str(os.getegid()),
                    CSM_BACKEND_SUBNET="172.30.247.0/29", CSM_GATEWAY_IP="172.30.247.2")
    for args in (("ps", "-aq"), ("volume", "ls", "-q"), ("network", "ls", "-q")):
        demo.require(not demo.run("docker", *args, "--filter", f"label=com.docker.compose.project={PROJECT}").stdout.strip(),
                     "Web test project already exists")
    ca_password, password, master, db_password, updated, reset = (token_hex(24).encode() for _ in range(6))
    markers = (ca_password, password, master, db_password, updated, reset)
    demo.create_test_pki(directory, ca_password)
    prompt = f"Enter pass phrase for {pki / 'ca.key'}:"
    command = ("setsid", "--ctty", "bash", "scripts/issue_admin_certificate.sh")
    code, output = demo.interactive(command, ((prompt, ca_password),), env=demo.ENV)
    demo.require(code == 0, "Could not issue test admin certificate")
    demo.check_bytes(output, markers, "certificate output")
    containers = []
    try:
        demo.stack("--profile", "demo", "build")
        demo.stack("up", "-d", "--wait", "manager", "gateway", demo.POSTGRES, WEB)
        credentials("create", password, markers)
        demo.configure_pg_password(db_password, markers)
        ca = pki / "ca.crt"
        browser = Browser(ca)
        browser.request("/", status=303)
        browser.request("/vault/initialize", fields={"password": master.decode()}, status=401)
        browser.request("/login", headers={"Host": "invalid.local"}, status=403)
        browser.request("/login", fields={"username": "admin"}, headers={"Origin": "https://invalid.local"}, status=403)
        browser.request("/login", fields={"username": "admin", "csrf": "wrong"}, status=403)
        browser.login(b"wrong-test-password", status=401)
        browser.login(password)
        demo.require(b"UNINITIALIZED" in browser.request("/vault"), "Wrong Manager state")
        browser.request("/vault/initialize", status=405)
        browser.post("/vault/initialize", password=master.decode(), confirmation=master.decode())
        demo.require(demo.status() == "SEALED", "CLI did not see web Initialize")
        bad = browser.post("/vault/unseal", password=updated.decode(), status=400)
        demo.check_bytes(bad, markers, "Unseal error")
        browser.post("/vault/unseal", password=master.decode())
        browser.post("/secrets/create", name="DB_PASSWORD", value=updated.decode(), confirm="yes")
        browser.post("/secrets/update", name="DB_PASSWORD", value=db_password.decode())
        meta = json.loads(demo.cli("secret", "list", markers=markers))
        demo.require(meta[0]["version"] == 2, "Web update did not increment the version")
        browser.post("/secrets/create", name="TO_DELETE", value=updated.decode(), confirm="yes")
        browser.post("/secrets/delete", name="TO_DELETE", status=400)
        browser.post("/secrets/delete", name="TO_DELETE", confirm="yes")
        for service in ("shop-client", "other-client"):
            browser.post("/services/register", service_id=service)
        browser.post("/policies/grant", service_id="shop-client", name="DB_PASSWORD")
        demo.application(demo.AUTHORIZED, "allowed", containers, markers, expected=demo.SUCCESS,
                         value=db_password, version=2)
        demo.application(demo.UNAUTHORIZED, "denied", containers, markers, expected=b"HTTP 403", absent=True)
        audit = browser.request("/audit?result=denied&service=other-client")
        demo.require(b"other-client" in audit and b"no_policy" in audit, "Web audit lacks denial")
        demo.require(b"shop-client" in browser.request("/audit?result=allowed"), "Web audit lacks success")
        for path in ("/", "/secrets", "/services", "/policies", "/audit", "/vault"):
            demo.check_bytes(browser.request(path), markers, "HTML or rendered forms")
        browser.post("/policies/revoke", service_id="shop-client", name="DB_PASSWORD", confirm="yes")
        demo.application(demo.AUTHORIZED, "revoked", containers, markers, expected=b"HTTP 403", absent=True)
        browser.post("/policies/grant", service_id="shop-client", name="DB_PASSWORD")
        browser.post("/vault/seal", confirm="yes")
        demo.application(demo.AUTHORIZED, "sealed", containers, markers, expected=b"HTTP 503", absent=True)
        browser.post("/vault/unseal", password=master.decode())
        demo.require(demo.status() == "UNSEALED", "CLI state diverged from web panel")
        print("W01, W02, W04–W14 PASS: real Manager, ACL, audit and PostgreSQL SELECT 1.")

        markup = "<b>demo</b>"
        response = browser.request("/secrets?" + urlencode({"q": markup}))
        demo.require(b"&lt;b&gt;demo&lt;/b&gt;" in response and markup.encode() not in response,
                     "Search input not safely escaped")
        demo.require("frame-ancestors 'none'" in {k.lower(): v for k, v in browser.headers.items()}["content-security-policy"],
                     "Missing CSP")
        browser_check(directory, ca, password, master)
        network_checks(demo.service_id(WEB))
        tls_checks(ca)
        demo.stack("stop", "manager")
        demo.require("Manager недоступен".encode() in browser.request("/vault"), "Panel hides Manager outage")
        demo.stack("up", "-d", "--wait", "manager")
        demo.require(b"SEALED" in browser.request("/vault"), "Manager auto-unsealed after restart")
        print("W15 PASS: outage and restarted Manager state are visible.")

        old = browser.cookie
        browser.post("/logout")
        browser.request("/", headers={"Cookie": old}, status=303)
        browser.login(password)
        old = browser.cookie
        credentials("reset", reset, markers)
        browser.request("/", headers={"Cookie": old}, status=303)
        browser.login(reset)
        old = browser.cookie
        demo.stack("up", "-d", "--force-recreate", "--wait", WEB)
        browser.request("/", headers={"Cookie": old}, status=303)
        browser.login(reset)
        for service in ("manager", WEB, "gateway", demo.POSTGRES):
            identity = demo.service_id(service)
            logs = demo.run("docker", "logs", identity)
            demo.check_bytes(logs.stdout + logs.stderr + demo.run("docker", "inspect", identity).stdout,
                             markers, "Docker logs and inspect")
        print("W03 and S01–S03, S07–S08, S13–S15 PASS: authorization, CSRF, safe output and session revocation.")
    finally:
        for name in containers:
            demo.run("docker", "rm", "-f", name, check=False)
        demo.stack("down", "--volumes")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="csm-admin-web-pki-") as directory:
        verify(Path(directory))
