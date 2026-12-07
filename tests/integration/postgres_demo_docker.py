"""Exercise the main compose.yaml with disposable PKI, networks and volumes."""

import hashlib
import json
import os
from pathlib import Path
from secrets import token_hex
from shutil import copyfile
import subprocess
from tempfile import TemporaryDirectory

from admin_cli_docker import CONFIRM_PASSWORD, CONFIRM_VALUE, PASSWORD, VALUE, interactive
from secret_api_docker import ROOT, check_images, require


PROJECT = "csm-final-test"
COMPOSE = ("docker", "compose", "-p", PROJECT, "-f", "compose.yaml")
ENV = dict(os.environ, CSM_BACKEND_SUBNET="172.30.249.0/29", CSM_GATEWAY_IP="172.30.249.2",
           CSM_CLIENT_UID=str(os.geteuid()), CSM_CLIENT_GID=str(os.getegid()), LC_ALL="C")
SUCCESS = "PostgreSQL: SELECT 1 вернул 1.".encode()
APP_ERROR = "PostgreSQL: подключение или запрос не выполнены.".encode()
POSTGRES = "postgres-demo"
AUTHORIZED = "authorized-client"
UNAUTHORIZED = "unauthorized-client"


def run(*args, check=True):
    return subprocess.run(args, cwd=ROOT, env=ENV, capture_output=True, check=check)


def stack(*args, check=True):
    return run(*COMPOSE, *args, check=check)


def sql(query):
    return stack("exec", "-T", POSTGRES, "psql", "-XAt", "-h", "/var/run/postgresql",
                 "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", query).stdout.strip()


def metadata(identity):
    return json.loads(run("docker", "inspect", identity).stdout)[0]


def service_id(service):
    return stack("ps", "-q", service).stdout.decode().strip()


def check_bytes(data, markers, subject):
    require(all(marker not in data for marker in markers), f"Unexpected test plaintext in {subject}")


def cli(*args, inputs=(), markers=()):
    command = [*COMPOSE, "exec", *([] if inputs else ["-T"]), "manager", "python", "-m", "app.cli", *args]
    if inputs:
        code, output = interactive(command, inputs, env=ENV)
    else:
        result = run(*command, check=False)
        code, output = result.returncode, result.stdout + result.stderr
    require(code == 0, f"Administrative command failed: {args}")
    check_bytes(output, markers, "CLI output")
    return output


def configure_pg_password(password, markers, *, initial=True):
    command = (*COMPOSE, "exec", "-e", "LC_ALL=C", POSTGRES, "psql", "-X",
               "-h", "/var/run/postgresql", "-U", "postgres", "-d", "postgres")
    command += ("-f", "/etc/csm-postgres/initial-password.psql") if initial else ("-c", r"\password csm_shop")
    inputs = (('Enter new password for user "csm_shop": ', password), ("Enter it again: ", password))
    code, output = interactive(command, inputs, env=ENV)
    require(code == 0, "Interactive PostgreSQL password setup failed")
    check_bytes(output, markers, "psql output")
    if not initial:
        return
    retry = stack("exec", "-T", POSTGRES, "psql", "-X", "-U", "postgres", "-d", "postgres",
                  "-f", "/etc/csm-postgres/initial-password.psql", check=False)
    require(retry.returncode != 0 and b"Initial setup refused" in retry.stderr,
            "Initial-password command could overwrite an existing credential")


def application(service, label, containers, markers, *, expected, absent=False, value=None, version=None):
    name = f"{PROJECT}-{label}"
    args = [*COMPOSE, "run", "-d", "--no-deps", "--name", name]
    if absent:
        args += ["--entrypoint", "sh", service, "-c",
                 'python -m client.fetch_secret; status=$?; test ! -e /run/secrets/db_password || exit 99; exit "$status"']
    elif expected == SUCCESS:
        args += ["--entrypoint", "sh", service, "-ec",
                 'python -m client.fetch_secret; test "$(stat -c %a /run/secrets/db_password)" = 600; '
                 'test "$(stat -f -c %T /run/secrets/db_password)" = tmpfs; '
                 'test "$(sha256sum /run/secrets/db_password | cut -d " " -f 1)" = "$1"',
                 "sh", hashlib.sha256(value).hexdigest()]
    else:
        args += [service]
    run(*args)
    containers.append(name)
    exit_code = int(run("docker", "wait", name).stdout)
    logs = run("docker", "logs", name)
    output = logs.stdout + logs.stderr
    check_bytes(output, markers, "client output")
    require(exit_code == (0 if expected == SUCCESS else 1) and expected in output,
            f"Unexpected application outcome: {label}, exit {exit_code}")
    require((SUCCESS in output) == (expected == SUCCESS), f"Unexpected SQL success message: {label}")
    if expected == SUCCESS:
        require(f"HTTP 200, версия {version}.".encode() in output, "Application did not deliver the expected version")
    if absent:
        require("Приложение прочитало".encode() not in output and APP_ERROR not in output,
                "Application ran after delivery failed")
    return name


def verify_isolation(authorized, unauthorized, manager, postgres):
    expected = {
        authorized: {"frontend", "database"}, unauthorized: {"frontend"},
        manager: {"backend"}, postgres: {"database"},
    }
    for name, networks in expected.items():
        info = metadata(name)
        require(set(info["NetworkSettings"]["Networks"]) == {f"{PROJECT}_{net}" for net in networks},
                "Unexpected Docker network membership")
        require(not info["HostConfig"]["PortBindings"], "Unexpected published port")
        require(not info["HostConfig"]["Privileged"] and info["HostConfig"]["NetworkMode"] != "host"
                and "no-new-privileges:true" in info["HostConfig"]["SecurityOpt"]
                and info["HostConfig"]["CapDrop"] == ["ALL"], "Unsafe container setup")
        require(not any("docker.sock" in mount["Destination"] for mount in info["Mounts"]),
                "Docker socket is visible")
        if name in {authorized, unauthorized}:
            mounts = {m["Destination"] for m in info["Mounts"] if m["Type"] == "bind"}
            require(mounts == {"/pki/ca.crt", "/pki/client.crt", "/pki/client.key"},
                    "Unexpected client bind mounts")
    manager_ip = metadata(manager)["NetworkSettings"]["Networks"][f"{PROJECT}_backend"]["IPAddress"]
    pg_ip = metadata(postgres)["NetworkSettings"]["Networks"][f"{PROJECT}_database"]["IPAddress"]
    probe = """
import errno, http.client, os, socket, ssl, sys
assert not os.path.exists('/run/csm-admin/admin.sock')
for host, address, port in zip(sys.argv[1::3], sys.argv[2::3], sys.argv[3::3]):
    try:
        socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except socket.gaierror:
        pass
    else:
        raise RuntimeError('Unexpected DNS name')
    try:
        with socket.create_connection((address, int(port)), timeout=3):
            raise RuntimeError('Unexpected direct connection')
    except TimeoutError:
        pass
    except OSError as exc:
        assert exc.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED}
context = ssl.create_default_context(cafile='/pki/ca.crt')
context.load_cert_chain('/pki/client.crt', '/pki/client.key')
connection = http.client.HTTPSConnection('gateway', 8443, context=context, timeout=5)
try:
    connection.request('POST', '/admin/seal')
    assert connection.getresponse().status == 404
finally:
    connection.close()
"""
    for service, targets in [(AUTHORIZED, ()), (UNAUTHORIZED, (POSTGRES, pg_ip, "5432"))]:
        stack("run", "--rm", "-T", "--no-deps", "--entrypoint", "python", service,
              "-c", probe, "manager", manager_ip, "8000", *targets)
    print("7: Manager and socket isolated; only the authorized client shares the database network.")


def check_stream(args, markers, label):
    with subprocess.Popen(args, cwd=ROOT, env=ENV, stdout=subprocess.PIPE) as process:
        tail = b""
        overlap = max(map(len, markers)) - 1
        while chunk := process.stdout.read(1024 * 1024):
            check_bytes(tail + chunk, markers, label)
            tail = chunk[-overlap:]
        require(process.wait() == 0, f"Could not check {label}")


def verify_storage(manager, gateway, postgres, containers, markers):
    tracked = run("git", "ls-files", "-z", check=False)
    if tracked.returncode == 0:
        for path in tracked.stdout.split(b"\0"):
            source = ROOT / os.fsdecode(path)
            if path and source.is_file() and not source.is_symlink():
                check_bytes(source.read_bytes(), markers, "tracked Git files")
        print("J: active random markers absent from tracked Git files.")
    for identity, path in [(manager, "/var/lib/csm"), (postgres, "/var/lib/postgresql/data")]:
        check_stream(["docker", "cp", f"{identity}:{path}/.", "-"], markers, "database volume")
    for identity in [manager, gateway, postgres, *containers]:
        check_bytes(run("docker", "inspect", identity).stdout, markers, "container configuration")
        logs = run("docker", "logs", identity)
        check_bytes(logs.stdout + logs.stderr, markers, "container logs")
        if metadata(identity)["State"]["Running"]:
            runtime = run("docker", "exec", identity, "cat", "/proc/1/cmdline", "/proc/1/environ").stdout
            check_bytes(runtime, markers, "running process arguments and environment")
        check_stream(["docker", "export", identity], markers, "container writable layer")
    check_images(*markers, images=tuple(dict.fromkeys(
        metadata(identity)["Image"] for identity in (manager, gateway, postgres, *containers)
    )))
    require(sql("""
        SELECT rolpassword LIKE 'SCRAM-SHA-256$%' AND NOT rolsuper AND NOT rolcreatedb
               AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
        FROM pg_authid WHERE rolname = 'csm_shop';
    """) == b"t", "Application role must use SCRAM and be unprivileged")
    require(sql("SELECT rolpassword IS NULL FROM pg_authid WHERE rolname = 'postgres';") == b"t",
            "Unexpected password on postgres superuser")
    require(sql("""
        SELECT count(*) = 2 AND bool_and(
            error IS NULL AND (type = 'local' AND auth_method = 'peer' AND user_name = ARRAY['postgres']
            OR type = 'host' AND auth_method = 'scram-sha-256' AND user_name = ARRAY['csm_shop']
            AND database = ARRAY['shop_demo'])
        ) FROM pg_hba_file_rules;
    """) == b"t", "Unexpected PostgreSQL host authentication")
    print("5–6: checked volume/image/runtime artifacts; SCRAM verifier present, no plaintext found.")


def create_test_pki(directory, password=None):
    scripts = directory / "scripts"
    scripts.mkdir()
    password = password if password is not None else token_hex(32).encode()
    pki = directory / "local/pki"
    for script, prompts in (
        ("init_pki.sh", ("Enter PEM pass phrase:", "Verifying - Enter PEM pass phrase:",
                         f"Enter pass phrase for {pki / 'ca.key'}:", f"Enter pass phrase for {pki / 'ca.key'}:")),
        ("issue_certificates.sh", (f"Enter pass phrase for {pki / 'ca.key'}:",) * 4),
    ):
        copyfile(ROOT / "scripts" / script, scripts / script)
        code, output = interactive(("setsid", "--ctty", "bash", str(scripts / script)),
                                   tuple((prompt, password) for prompt in prompts), env=ENV)
        require(code == 0, f"Disposable PKI setup failed at {script}")
        check_bytes(output, (password,), "OpenSSL output")
    print("B: the project scripts created a new test CA and all three certificates.")


def verify_tls_and_network():
    subprocess.run(
        ["python3", "scripts/test_isolation.py"], cwd=ROOT, check=True,
        env=dict(ENV, CSM_ISOLATION_PROJECT=PROJECT, CSM_ISOLATION_COMPOSE="compose.yaml"),
    )
    probe = """
import http.client, socket, ssl
ca = '/pki/ca.crt'
context = ssl.create_default_context(cafile=ca)
context.load_cert_chain('/pki/client.crt', '/pki/client.key')
for claims in [(), ('shop-client',), ('shop-client', 'other-client')]:
    conn = http.client.HTTPSConnection('gateway', 8443, context=context, timeout=5)
    conn.putrequest('GET', '/v1/secrets/DB_PASSWORD')
    for claim in claims:
        conn.putheader('X-CSM-Service-ID', claim)
    conn.endheaders()
    assert conn.getresponse().status == 403
    conn.close()
for trust, hostname in ((None, 'gateway'), (ca, 'wrong-gateway')):
    invalid = ssl.create_default_context(cafile=trust)
    invalid.load_cert_chain('/pki/client.crt', '/pki/client.key')
    with socket.create_connection(('gateway', 8443), timeout=5) as conn:
        try:
            with invalid.wrap_socket(conn, server_hostname=hostname):
                raise RuntimeError('Unexpected successful TLS verification')
        except ssl.SSLCertVerificationError as exc:
            if trust is not None:
                assert exc.verify_code == 62
"""
    stack("run", "--rm", "-T", "--no-deps", "--entrypoint", "python", UNAUTHORIZED, "-c", probe)
    for service in ("gateway", POSTGRES):
        stack("exec", "-T", service, "test", "!", "-e", "/run/csm-admin/admin.sock")
    print("E/F: wrong trust and hostname failed TLS; client headers did not change the ACL denial.")


def no_pg_password():
    probe = """
import psycopg
try:
    with psycopg.connect(host='postgres-demo', user='csm_shop', dbname='shop_demo',
                         passfile='/dev/null', sslmode='disable', connect_timeout=5) as conn:
        conn.execute('SELECT 1')
except psycopg.OperationalError as exc:
    assert 'no password supplied' in str(exc)
else:
    raise RuntimeError('PostgreSQL accepted a connection without a password')
"""
    stack("run", "--rm", "-T", "--no-deps", "--entrypoint", "python", AUTHORIZED, "-c", probe)


def manager_sql(statement):
    script = """
import json, os, sys
from app.database import connect_db
with connect_db(os.environ['CSM_DB_PATH']) as conn, conn:
    print(json.dumps(conn.execute(sys.argv[1]).fetchall()))
"""
    return json.loads(stack("exec", "-T", "manager", "python", "-c", script, statement).stdout)


def status():
    return json.loads(cli("status"))["status"]


def verify(directory):
    missing = directory / "missing"
    (missing / "server").mkdir(parents=True)
    ENV["CSM_PKI_DIR"] = str(missing)
    services = stack("--profile", "demo", "config", "--services").stdout.decode().splitlines()
    require(set(services) == {"manager", "gateway", POSTGRES, AUTHORIZED, UNAUTHORIZED},
            "The main configuration does not contain all five services")
    require(not stack("ps", "-aq").stdout.strip(), "PostgreSQL test project already exists")
    for suffix in ("manager-data", "postgres-demo-data"):
        require(run("docker", "volume", "inspect", f"{PROJECT}_{suffix}", check=False).returncode != 0,
                "A PostgreSQL test volume already exists")
    master, password, wrong = (token_hex(32).encode() for _ in range(3))
    markers = (master, password, wrong)
    containers = []
    unseal = ((PASSWORD, master),)
    try:
        subprocess.run([*COMPOSE, "--profile", "demo", "build"], cwd=ROOT, env=ENV, check=True)
        missing_pki = stack("up", "-d", "--wait", "--wait-timeout", "12", "gateway", check=False)
        logs = stack("logs", "gateway", check=False)
        require(missing_pki.returncode != 0 and (
            b"bind source path does not exist" in missing_pki.stderr
            or b"cannot load certificate" in logs.stdout + logs.stderr
        ),
                "Gateway did not fail as expected without certificates")
        ENV["CSM_PKI_DIR"] = str(directory / "local/pki")
        create_test_pki(directory)
        subprocess.run([*COMPOSE, "up", "-d", "--wait", "manager", "gateway", POSTGRES],
                       cwd=ROOT, env=ENV, check=True)
        stack("exec", "-T", "gateway", "nginx", "-t")
        require(sql("SELECT version();").startswith(b"PostgreSQL 16.16"), "Unexpected PostgreSQL version")
        cluster = sql("SELECT system_identifier FROM pg_control_system();")
        require(status() == "UNINITIALIZED", "Manager did not start uninitialized")
        application(AUTHORIZED, "uninitialized", containers, markers, expected=b"HTTP 503", absent=True)
        configure_pg_password(password, markers)
        no_pg_password()
        cli("initialize", inputs=((PASSWORD, master), (CONFIRM_PASSWORD, master)), markers=markers)
        require(status() == "SEALED", "Initialize should leave the vault sealed")
        cli("unseal", inputs=unseal, markers=markers)
        cli("secret", "create", "DB_PASSWORD", inputs=((VALUE, password), (CONFIRM_VALUE, password)), markers=markers)
        for identity in ("shop-client", "other-client"):
            cli("service", "register", identity)
        cli("policy", "grant", "shop-client", "DB_PASSWORD")
        require(len(json.loads(cli("secret", "list", markers=markers))) == 1, "Missing secret metadata")
        allowed = application(AUTHORIZED, "allowed", containers, markers, expected=SUCCESS, value=password, version=1)
        denied = application(UNAUTHORIZED, "denied", containers, markers, expected=b"HTTP 403", absent=True)
        print("1–2: authorized SELECT 1 succeeded; unauthorized got 403 without creating a file.")
        verify_tls_and_network()
        manager_sql("CREATE TRIGGER reject_test_audit BEFORE INSERT ON audit_log "
                    "BEGIN SELECT RAISE(ABORT, 'test audit unavailable'); END;")
        application(AUTHORIZED, "audit-unavailable", containers, markers, expected=b"HTTP 500", absent=True)
        manager_sql("DROP TRIGGER reject_test_audit")
        require(manager_sql("PRAGMA foreign_key_check") == [], "Inconsistent Manager foreign keys")

        cli("secret", "update", "DB_PASSWORD", inputs=((VALUE, wrong), (CONFIRM_VALUE, wrong)), markers=markers)
        require(json.loads(cli("secret", "list", markers=markers))[0]["version"] == 2,
                "Manager did not create version two")
        application(AUTHORIZED, "wrong", containers, markers, expected=APP_ERROR)
        pg_logs = run("docker", "logs", service_id(POSTGRES))
        require(b'password authentication failed for user "csm_shop"' in pg_logs.stdout + pg_logs.stderr,
                "PostgreSQL did not confirm password authentication failure")
        print("3: PostgreSQL rejected the incorrect password after a successful CSM read.")
        configure_pg_password(wrong, markers, initial=False)
        application(AUTHORIZED, "updated", containers, markers, expected=SUCCESS, value=wrong, version=2)
        stack("stop", POSTGRES)
        application(AUTHORIZED, "postgres-stopped", containers, markers, expected=APP_ERROR)
        stack("up", "-d", "--wait", POSTGRES)
        cli("seal")
        application(AUTHORIZED, "sealed", containers, markers, expected=b"HTTP 503", absent=True)
        print("4: sealed Manager refused delivery and no file was created.")
        audit = json.loads(cli("audit", "list", "--limit", "10", markers=markers))
        require({(row["service_id"], row["result"], row["reason"]) for row in audit} >= {
            ("shop-client", "allowed", "ok"), ("other-client", "denied", "no_policy"),
        }, "Missing success or denial in audit")
        require(all(row["occurred_at"] and row["request_id"] and row["action"] == "read"
                    and row["secret_name"] == "DB_PASSWORD" for row in audit), "Incomplete audit fields")

        manager, gateway, postgres = map(service_id, ("manager", "gateway", POSTGRES))
        verify_isolation(allowed, denied, manager, postgres)
        verify_storage(manager, gateway, postgres, containers, markers)
        subprocess.run([*COMPOSE, "up", "-d", "--force-recreate", "--wait", "manager", "gateway", POSTGRES],
                       cwd=ROOT, env=ENV, check=True)
        require(service_id("manager") != manager and service_id(POSTGRES) != postgres,
                "Services were not replaced")
        require(sql("SELECT system_identifier FROM pg_control_system();") == cluster,
                "PostgreSQL was reinitialized")
        require(status() == "SEALED", "Manager automatically unsealed")
        require(json.loads(cli("audit", "list", "--limit", "10", markers=markers)) == audit,
                "Audit did not persist across container replacement")
        application(AUTHORIZED, "restarted-sealed", containers, markers, expected=b"HTTP 503", absent=True)
        cli("unseal", inputs=unseal, markers=markers)
        application(AUTHORIZED, "restarted", containers, markers, expected=SUCCESS, value=wrong, version=2)
        print("8: both volumes survived replacement; manual Unseal restored the same SQL connection.")
    finally:
        for container in containers:
            run("docker", "rm", "-f", container, check=False)
        subprocess.run([*COMPOSE, "down", "--volumes"], cwd=ROOT, env=ENV, check=True)


if __name__ == "__main__":
    with TemporaryDirectory(prefix="csm-final-pki-") as directory:
        verify(Path(directory))
