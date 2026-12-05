"""Exercise the secret API with real Docker containers. Run from the host with Python 3."""

import errno
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
from secrets import token_hex
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[2] if len(sys.argv) == 1 else Path.cwd()
SECRET_PATH = "/v1/secrets/DB_PASSWORD"
DB_PATH = "/tmp/csm-isolation/secrets.db"
MANAGER_IMAGE = "csm-isolation-manager"
GATEWAY_IMAGE = "nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
PROJECT = "csm-api-test"
COMPOSE = ("docker", "compose", "-p", PROJECT, "-f", "compose.isolation.yaml",
           "-f", "tests/integration/compose.secret-api.yaml")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def serve(mode):
    """Seed and serve in the same process, so the KEK never needs exporting."""
    import uvicorn

    from app.access import AccessService
    from app.main import create_app
    from app.secrets import SecretService
    from app.state import VaultState

    path = Path(os.environ["CSM_DB_PATH"])
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists():
        raise RuntimeError("The test Manager needs a fresh temporary database")
    vault = VaultState(path)
    password = token_hex(32)
    vault.initialize(password)
    vault.unseal(password)
    del password
    value = token_hex(32)
    SecretService(vault).create("DB_PASSWORD", value)
    path.with_suffix(".sha256").write_text(hashlib.sha256(value.encode()).hexdigest())
    del value
    access = AccessService(vault)
    access.register_service("shop-client")
    access.register_service("other-client")
    access.grant_read("shop-client", "DB_PASSWORD")
    if mode == "sealed":
        vault.seal()
    app = create_app(vault, trusted_gateway_ip=os.environ["CSM_TRUSTED_GATEWAY_IP"])
    uvicorn.run(app, host="0.0.0.0", port=8000, workers=1, proxy_headers=False)


def request(context, path=SECRET_PATH, *, method="GET", claims=()):
    conn = http.client.HTTPSConnection("gateway", 8443, context=context, timeout=5)
    try:
        conn.putrequest(method, path)
        for claim in claims:
            conn.putheader("X-CSM-Service-ID", claim)
        conn.endheaders()
        response = conn.getresponse()
        return response.status, response.read(), response.getheader("Cache-Control")
    finally:
        conn.close()


def check_frontend_isolation(manager_ip):
    try:
        socket.getaddrinfo("manager", 8000, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        require(exc.errno in {socket.EAI_NONAME, socket.EAI_NODATA, socket.EAI_AGAIN},
                "Unexpected DNS result")
    else:
        raise RuntimeError("Manager IP resolved from frontend")
    try:
        with socket.create_connection((manager_ip, 8000), timeout=3):
            raise RuntimeError("Frontend client connected directly to Manager")
    except TimeoutError:
        return
    except OSError as exc:
        if exc.errno not in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED}:
            raise


def probe(scenario, manager_ip):
    require(not Path("/run/csm-admin/admin.sock").exists(), "Admin socket is visible to frontend")
    context = ssl.create_default_context(cafile="/pki/ca.crt")
    if scenario != "no-cert":
        context.load_cert_chain("/pki/client.crt", "/pki/client.key")
    status, body, cache = request(context)
    if scenario == "shop":
        require(status == 200 and cache == "no-store", "Authorized read or cache policy failed")
        # This stdout is piped into the host test process. The container uses log-driver=none.
        sys.stdout.buffer.write(body)
    elif scenario == "sealed":
        require(status == 503 and json.loads(body) == {"detail": "Vault is closed"},
                "A sealed vault did not refuse the request")
    elif scenario == "other":
        require(status == 403 and json.loads(body) == {"detail": "Access denied"}, "ACL denial failed")
        for claims in [("shop-client",), ("shop-client", "other-client", "shop-client")]:
            require(request(context, claims=claims) == (status, body, cache),
                    "Client-supplied identity changed the denial")
        check_frontend_isolation(manager_ip)
        for path, method in [("/admin/unseal", "POST"), ("/admin/secrets", "GET"),
                             ("/docs", "GET"), ("/openapi.json", "GET"), (SECRET_PATH, "POST")]:
            expected = 405 if path == SECRET_PATH else 404
            require(request(context, path, method=method)[0] == expected, "Unexpected route or method")
    else:
        reason = b"No required SSL certificate was sent" if scenario == "no-cert" else b"The SSL certificate error"
        require(status == 400 and reason in body, "Unexpected response for invalid client certificate")


def command(*args, env=None):
    return subprocess.check_output(args, cwd=ROOT, env=env, stderr=subprocess.PIPE)


def client(scenario, manager_ip, keypair=(), *, project=PROJECT):
    mounts = [(Path(__file__).resolve(), "/test/secret_api_docker.py"),
              (ROOT / "local/pki/ca.crt", "/pki/ca.crt")]
    if keypair:
        mounts += list(zip(keypair, ("/pki/client.crt", "/pki/client.key")))
    args = ["docker", "run", "--rm", "--log-driver", "none", "--network", f"{project}_frontend"]
    for source, target in mounts:
        args += ["--mount", f"type=bind,src={source},dst={target},readonly"]
    return command(*args, "python:3.12-slim", "python", "/test/secret_api_docker.py",
                   "probe", scenario, manager_ip)


def keypair(identity):
    path = ROOT / "local/pki/clients" / identity
    return path / f"{identity}.crt", path / f"{identity}.key"


def container_data(service, env):
    identity = command(*COMPOSE, "ps", "-q", service, env=env).decode().strip()
    return identity, json.loads(command("docker", "inspect", identity))[0]


def check_images(*markers, images=(MANAGER_IMAGE, GATEWAY_IMAGE)):
    with tempfile.TemporaryFile() as image_export:
        subprocess.run(["docker", "image", "save", *images],
                       cwd=ROOT, stdout=image_export, check=True)
        image_export.seek(0)
        with tarfile.open(fileobj=image_export) as archive:
            manifest = json.load(archive.extractfile("manifest.json"))
            layers = {name for image in manifest for name in image["Layers"]}
            require(bool(layers), "No image layers were inspected")
            for name in layers:
                layer = archive.extractfile(name)
                magic = layer.read(4)
                layer.seek(0)
                require(magic != b"\x28\xb5\x2f\xfd", "Unsupported zstd layer in docker image save")
                stream = gzip.GzipFile(fileobj=layer) if magic.startswith(b"\x1f\x8b") else layer
                tail = b""
                while chunk := stream.read(1024 * 1024):
                    require(all(marker not in tail + chunk for marker in markers), "Marker found in Docker image layer")
                    tail = chunk[-(max(map(len, markers)) - 1):]
            for image in manifest:
                config = archive.extractfile(image["Config"]).read()
                require(all(marker not in config for marker in markers), "Marker found in Docker image configuration")
    print(f"H: marker absent from {len(layers)} image layers and image configurations")


def audit_and_leaks(manager, gateway, marker):
    rows = json.loads(command(
        "docker", "exec", manager, "python", "-c",
        "import json, sqlite3, sys; db=sqlite3.connect(sys.argv[1]); "
        "print(json.dumps(db.execute('SELECT service_id, secret_name, action, result, reason, "
        "request_id, occurred_at FROM audit_log ORDER BY id').fetchall()))", DB_PATH,
    ))
    require(len(rows) == 4 and [row[:5] for row in rows] == [
        ["shop-client", "DB_PASSWORD", "read", "allowed", "ok"],
        *[["other-client", "DB_PASSWORD", "read", "denied", "no_policy"]] * 3,
    ], "Unexpected audit events")
    require(len({row[5] for row in rows}) == 4 and all(len(row[5]) == 32 and row[6] for row in rows),
            "Missing unique request IDs or timestamps")
    require(marker not in json.dumps(rows).encode(), "Marker found in audit")
    print("I: one allowed and three denied reads audited; TLS rejections did not reach Manager")

    db_files = command("docker", "exec", manager, "tar", "-cf", "-", "-C", "/tmp/csm-isolation", ".")
    require(marker not in db_files, "Marker found in SQLite files")
    for container in (manager, gateway):
        require(marker not in command("docker", "inspect", container), "Marker found in container metadata")
        logs = subprocess.run(["docker", "logs", container], capture_output=True, check=True)
        require(marker not in logs.stdout and marker not in logs.stderr, "Marker found in container logs")
    print("H: marker absent from SQLite files, container logs and inspect (including environment)")
    check_images(marker)


def run():
    env = dict(os.environ, CSM_BACKEND_SUBNET="172.30.252.0/29", CSM_GATEWAY_IP="172.30.252.2",
               CSM_TEST_VAULT_STATE="unsealed")
    subprocess.run([*COMPOSE, "config", "--quiet"], cwd=ROOT, env=env, check=True)
    # Refuse to take over an already-created test project.
    require(not command(*COMPOSE, "ps", "-aq", env=env).strip(), "Test project already exists")
    try:
        subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, env=env, check=True)
        subprocess.run([*COMPOSE, "exec", "-T", "gateway", "nginx", "-t"], cwd=ROOT, env=env, check=True)
        manager, info = container_data("manager", env)
        gateway, _ = container_data("gateway", env)
        manager_ip = info["NetworkSettings"]["Networks"][f"{PROJECT}_backend"]["IPAddress"]
        response = json.loads(client("shop", manager_ip, keypair("shop-client")))
        marker = response.get("value", "").encode()
        digest = command("docker", "exec", manager, "cat", "/tmp/csm-isolation/secrets.sha256").decode()
        require(len(marker) == 64 and hashlib.sha256(marker).hexdigest() == digest,
                "Unexpected value returned by the authenticated route")
        require(response == {"name": "DB_PASSWORD", "version": 1, "value": marker.decode()},
                "Unexpected secret response contract")
        print("A: authorized client got the correct value and version over mTLS, with no-store")
        client("other", manager_ip, keypair("other-client"))
        print("B, C, F, J: denied by ACL, header spoofing ineffective, Manager unreachable, admin closed")
        client("no-cert", manager_ip)
        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / "foreign.crt", Path(directory) / "foreign.key"
            command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc",
                    "-days", "1", "-subj", "/CN=shop-client", "-addext", "extendedKeyUsage=clientAuth",
                    "-out", cert, "-keyout", key)
            client("untrusted", manager_ip, (cert, key))
        print("D, E: missing and untrusted certificates both rejected by NGINX")
        audit_and_leaks(manager, gateway, marker)

        env["CSM_TEST_VAULT_STATE"] = "sealed"
        subprocess.run([*COMPOSE, "up", "-d", "--force-recreate", "--wait"], cwd=ROOT, env=env, check=True)
        client("sealed", manager_ip, keypair("shop-client"))
        print("G: trusted client got HTTP 503 with the vault sealed")
    finally:
        subprocess.run([*COMPOSE, "down", "--volumes"], cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        run()
    elif sys.argv[1] == "serve":
        serve(sys.argv[2])
    else:
        probe(*sys.argv[2:])
