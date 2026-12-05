"""Verify the client and tmpfs with an ordinary Manager and a disposable Docker volume."""

import hashlib
import json
import os
from pathlib import Path
from secrets import token_hex
import subprocess
import tempfile

from admin_cli_docker import CONFIRM_PASSWORD, CONFIRM_VALUE, PASSWORD, VALUE, interactive
from secret_api_docker import GATEWAY_IMAGE, ROOT, check_images, client as probe_gateway, require


PROJECT = "csm-delivery-test"
AUTHORIZED = "authorized-client"
DENIED = "unauthorized-client"
CLIENT_IMAGE = "csm-delivery-client"
PATH = "/run/secrets/db_password"
COMPOSE = ("docker", "compose", "-p", PROJECT, "-f", "compose.isolation.yaml", "-f", "compose.client.yaml")
ENV = dict(os.environ, CSM_BACKEND_SUBNET="172.30.250.0/29", CSM_GATEWAY_IP="172.30.250.2",
           CSM_CLIENT_UID=str(os.geteuid()), CSM_CLIENT_GID=str(os.getegid()))


def run(*args, check=True, **kwargs):
    return subprocess.run(args, cwd=ROOT, env=ENV, capture_output=True, check=check, **kwargs)


def execute(*args, user=None, service=AUTHORIZED, check=True):
    identity = ["--user", user] if user is not None else []
    return run(*COMPOSE, "exec", "-T", *identity, service, *args, check=check)


def cli(*args, inputs=(), markers=()):
    command = [*COMPOSE, "exec", *([] if inputs else ["-T"]), "manager", "python", "-m", "app.cli", *args]
    if inputs:
        code, output = interactive(command, inputs, env=ENV)
    else:
        result = run(*command, check=False)
        code, output = result.returncode, result.stdout + result.stderr
    require(code == 0 and all(marker not in output for marker in markers), f"CLI failed: {args}")
    return output


def inspect(service):
    identity = run(*COMPOSE, "ps", "-aq", service).stdout.decode().strip()
    return json.loads(run("docker", "inspect", identity).stdout)[0]


def fetch(service=AUTHORIZED, *, delivered=None, refusal=None, env=()):
    parameters = [item for assignment in env for item in ("-e", assignment)]
    result = run(*COMPOSE, "exec", "-T", *parameters, service,
                 "python", "-m", "client.fetch_secret", check=False)
    verify_result(result, delivered=delivered, refusal=refusal)


def verify_result(result, *, delivered=None, refusal=None):
    demo = "Приложение прочитало секрет из файла.".encode()
    if delivered is not None:
        expected = f"HTTP 200, версия {delivered}.".encode()
        require(result.returncode == 0 and expected in result.stdout and demo in result.stdout,
                "Client did not deliver the expected version to the demo")
    else:
        require(result.returncode == 1 and refusal.encode() in result.stderr and demo not in result.stdout,
                "Client did not fail safely for the expected reason")


def fingerprint(value, *, service=AUTHORIZED):
    expected = hashlib.sha256(value).hexdigest()
    digest = execute(
        "python", "-c", "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())",
        PATH, service=service,
    ).stdout.decode().strip()
    require(digest == expected, "File contents differ from the value initialized through the CLI")


def file_absent(service):
    execute("test", "!", "-e", PATH, service=service)


def check_mounts():
    flags = {"nosuid", "nodev", "noexec", "rw"}
    for service in (AUTHORIZED, DENIED):
        mounts = execute("cat", "/proc/self/mountinfo", service=service).stdout.decode().splitlines()
        [mount] = [line.split(" - ") for line in mounts if line.split()[4] == "/run/secrets"]
        require(mount[1].split()[0] == "tmpfs" and flags <= set(mount[0].split()[5].split(",")),
                f"Wrong tmpfs type or mount flags for {service}")
        directory = execute("stat", "-c", "%a %u %g", "/run/secrets", service=service).stdout.decode().strip()
        require(directory == f"700 {os.geteuid()} {os.getegid()}", "Wrong tmpfs ownership or mode")
    attributes = execute("stat", "-c", "%a %u %g", PATH).stdout.decode().strip()
    require(attributes == f"600 {os.geteuid()} {os.getegid()}", "Wrong file ownership or mode")
    file_absent(DENIED)
    other_uid = 10002 if os.geteuid() != 10002 else 10003
    failure = execute("python", "-c", "import sys; open(sys.argv[1], 'rb').close()", PATH,
                      user=f"{other_uid}:{other_uid}", check=False)
    require(failure.returncode != 0 and b"PermissionError" in failure.stderr,
            "A different unprivileged user could read the secret")
    print("C–D: separate tmpfs, nosuid/nodev/noexec, file 0600 and foreign UID denied")


def manager_ip():
    return inspect("manager")["NetworkSettings"]["Networks"][f"{PROJECT}_backend"]["IPAddress"]


def check_isolation():
    for service in (AUTHORIZED, DENIED):
        details = inspect(service)
        require(set(details["NetworkSettings"]["Networks"]) == {f"{PROJECT}_frontend"},
                "A client is attached outside frontend")
        require(details["HostConfig"]["ReadonlyRootfs"] and not details["HostConfig"]["Privileged"],
                "Client container is not restricted")
        mounts = {mount["Destination"]: mount["RW"] for mount in details["Mounts"]
                  if (mount["Type"], mount["Destination"]) != ("tmpfs", "/run/secrets")}
        require(mounts == {"/pki/ca.crt": False, "/pki/client.crt": False, "/pki/client.key": False},
                "Unexpected certificate or private key mount")
        execute("test", "!", "-e", "/run/csm-admin/admin.sock", service=service)
        isolation = """
import errno, http.client, socket, ssl, sys
try:
    socket.getaddrinfo("manager", 8000, type=socket.SOCK_STREAM)
except socket.gaierror as err:
    assert err.errno in {socket.EAI_NONAME, socket.EAI_NODATA, socket.EAI_AGAIN}
else:
    raise SystemExit("Unexpected Manager DNS record")
try:
    socket.create_connection((sys.argv[1], 8000), timeout=3).close()
except TimeoutError:
    pass
except OSError as err:
    assert err.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED}
else:
    raise SystemExit("Unexpected connection to Manager")
context = ssl.create_default_context(cafile="/pki/ca.crt")
context.load_cert_chain("/pki/client.crt", "/pki/client.key")
conn = http.client.HTTPSConnection("gateway", 8443, context=context, timeout=5)
conn.request("POST", "/admin/seal")
assert conn.getresponse().status == 404
conn.close()
"""
        execute("python", "-c", isolation, manager_ip(), service=service)
    print("K: both clients isolated from Manager DNS/IP and its administrative interface")


def check_certificates(directory):
    foreign_crt, foreign_key = directory / "foreign.crt", directory / "foreign.key"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
        "-subj", "/CN=shop-client", "-addext", "extendedKeyUsage=clientAuth",
        "-out", foreign_crt, "-keyout", foreign_key)
    before = json.loads(cli("audit", "list", "--limit", "100"))
    fetch(DENIED, refusal="загрузить сертификаты", env=("CSM_CLIENT_CERT=/pki/missing.crt",))
    probe_gateway("no-cert", manager_ip(), project=PROJECT)
    fetch(DENIED, refusal="TLS", env=("CSM_GATEWAY_URL=https://wrong-gateway:8443",))
    identity = f"{os.geteuid()}:{os.getegid()}"
    tmpfs = f"/run/secrets:rw,noexec,nosuid,nodev,size=128k,uid={os.geteuid()},gid={os.getegid()},mode=0700"
    original_ca = ROOT / "local/pki/ca.crt"
    for ca, cert, key, expected in (
        (original_ca, foreign_crt, foreign_key, "HTTP 400"),
        (foreign_crt, ROOT / "local/pki/clients/shop-client/shop-client.crt",
         ROOT / "local/pki/clients/shop-client/shop-client.key", "TLS"),
    ):
        args = ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL",
                "--user", identity, "--network", f"{PROJECT}_frontend", "--tmpfs", tmpfs]
        for src, name in [(ca, "ca.crt"), (cert, "client.crt"), (key, "client.key")]:
            args.extend(("--mount", f"type=bind,src={src},dst=/pki/{name},readonly"))
        # Check the failed fetch and absence of the destination in the same live container.
        result = run(*args, CLIENT_IMAGE, "sh", "-c",
                     f"python -m client.fetch_secret; status=$?; test ! -e {PATH} || exit 99; exit \"$status\"",
                     check=False)
        verify_result(result, refusal=expected)
    file_absent(DENIED)
    require(json.loads(cli("audit", "list", "--limit", "100")) == before,
            "A request with an invalid certificate reached the Manager audit")
    print("I: no certificate, untrusted client or server CA, and wrong hostname all refused")


def no_markers(data, markers, subject):
    require(all(marker not in data for marker in markers), f"Control value found in {subject}")


def check_leaks(markers, container_details):
    manager = inspect("manager")["Id"]
    database = run("docker", "cp", f"{manager}:/var/lib/csm/.", "-").stdout
    no_markers(database, markers, "SQLite directory")
    for details in [inspect("manager"), inspect("gateway"), *container_details]:
        identity = details["Id"]
        no_markers(json.dumps(details).encode(), markers, "docker inspect and environment")
        logs = run("docker", "logs", identity)
        no_markers(logs.stdout + logs.stderr, markers, "container logs")
        if details["State"]["Running"]:
            process = run("docker", "exec", identity, "cat", "/proc/1/cmdline", "/proc/1/environ").stdout
            no_markers(process, markers, "main process arguments and environment")
        if details["Config"]["Labels"].get("com.docker.compose.service") in {AUTHORIZED, DENIED}:
            with tempfile.TemporaryFile() as archive:
                subprocess.run(["docker", "export", identity], cwd=ROOT, env=ENV, stdout=archive, check=True)
                archive.seek(0)
                tail = b""
                while chunk := archive.read(1024 * 1024):
                    no_markers(tail + chunk, markers, "client writable layer and files")
                    tail = chunk[-(max(map(len, markers)) - 1):]
    check_images(*markers, images=("csm-isolation-manager", GATEWAY_IMAGE, CLIENT_IMAGE))
    print("J: controls absent from checked SQLite, logs, inspect, args, image layers and exported files")


def verify(directory):
    override = directory / "delivery-test.yaml"
    override.write_text(
        "services:\n  gateway:\n    networks:\n      frontend:\n        aliases: [wrong-gateway]\n"
        "  authorized-client:\n    command: [sleep, infinity]\n"
        "  unauthorized-client:\n    command: [sleep, infinity]\n"
    )
    stack = (*COMPOSE, "-f", str(override))
    run(*stack, "config", "--quiet")
    require(not run(*COMPOSE, "ps", "-aq").stdout.strip(), "Delivery test project already exists")
    require(run("docker", "volume", "inspect", f"{PROJECT}_manager-data", check=False).returncode != 0,
            "Delivery test volume already exists")
    password, first, second = (token_hex(32).encode() for _ in range(3))
    markers = (password, first, second)
    unseal = ((PASSWORD, password),)
    try:
        subprocess.run([*stack, "up", "-d", "--build", "--wait"], cwd=ROOT, env=ENV, check=True)
        run(*COMPOSE, "exec", "-T", "gateway", "nginx", "-t")
        cli("initialize", inputs=((PASSWORD, password), (CONFIRM_PASSWORD, password)), markers=markers)
        cli("unseal", inputs=unseal, markers=markers)
        cli("secret", "create", "DB_PASSWORD", inputs=((VALUE, first), (CONFIRM_VALUE, first)), markers=markers)
        for identity in ("shop-client", "other-client"):
            cli("service", "register", identity)
        cli("policy", "grant", "shop-client", "DB_PASSWORD")

        fetch(delivered=1)
        fingerprint(first)
        print("A: HTTP 200, correct value and version 1 read from tmpfs by the demo")
        fetch(DENIED, refusal="HTTP 403")
        file_absent(DENIED)
        print("B: HTTP 403, no file and no demo for other-client")
        check_mounts()
        fetch(refusal="каталога секретов", env=("CSM_SECRET_FILE=/app/db_password",))
        execute("test", "!", "-e", "/app/db_password")

        run(*COMPOSE, "restart", AUTHORIZED)
        file_absent(AUTHORIZED)
        fetch(delivered=1)
        fingerprint(first)
        print("E: restart without fetching cleared tmpfs; explicit new delivery succeeded")

        cli("seal")
        run(*COMPOSE, "restart", AUTHORIZED)
        fetch(refusal="HTTP 503")
        file_absent(AUTHORIZED)
        cli("unseal", inputs=unseal, markers=markers)
        fetch(delivered=1)
        print("F: 503 with no delivery while SEALED; delivery resumed after Unseal")

        cli("policy", "revoke", "shop-client", "DB_PASSWORD")
        fetch(refusal="HTTP 403")
        fingerprint(first)
        cli("policy", "grant", "shop-client", "DB_PASSWORD")
        fetch(delivered=1)
        print("G: revoke refused a fresh delivery, kept the old file and did not start the demo")
        cli("secret", "update", "DB_PASSWORD", inputs=((VALUE, second), (CONFIRM_VALUE, second)), markers=markers)
        previous_inode = execute("stat", "-c", "%i", PATH).stdout
        fetch(delivered=2)
        fingerprint(second)
        require(execute("stat", "-c", "%i", PATH).stdout != previous_inode, "File was not atomically replaced")
        print("H: version 2 delivered into a new inode with the expected value")

        check_certificates(directory)
        check_isolation()
        details = [inspect(AUTHORIZED), inspect(DENIED)]
        check_leaks(markers, details)

        # Drop the idle test override and exercise both real Dockerfile commands.
        run(*COMPOSE, "up", "-d", "--no-deps", "--force-recreate", AUTHORIZED, DENIED)
        for service, code, message in [(AUTHORIZED, 0, "HTTP 200, версия 2"), (DENIED, 1, "HTTP 403")]:
            current = inspect(service)
            require(int(run("docker", "wait", current["Id"]).stdout) == code, "Unexpected client exit code")
            logs = run("docker", "logs", current["Id"])
            output = logs.stdout + logs.stderr
            require(message.encode() in output, "Unexpected output from default client command")
            no_markers(output, markers, "default client logs")
        rows = json.loads(cli("audit", "list", "--limit", "100"))
        for service, outcome, reason in [
            ("shop-client", "allowed", "ok"), ("shop-client", "denied", "sealed"),
            ("shop-client", "denied", "no_policy"), ("other-client", "denied", "no_policy"),
        ]:
            require(any((row["service_id"], row["result"], row["reason"]) == (service, outcome, reason)
                        and row["secret_name"] == "DB_PASSWORD" and row["action"] == "read"
                        and row["request_id"] and row["occurred_at"] for row in rows),
                    "Missing expected audit record")
        require(sum(row["reason"] == "sealed" for row in rows) == 2,
                "The HTTP 503 delivery did not stop after the configured two attempts")
        no_markers(json.dumps(rows).encode(), markers, "audit results")
        print("L: allowed/denied requests audited; both default Docker commands behaved as expected")
    finally:
        subprocess.run([*COMPOSE, "down", "--volumes"], cwd=ROOT, env=ENV, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="csm-delivery-") as directory:
        verify(Path(directory))
