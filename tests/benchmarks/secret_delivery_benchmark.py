"""Measure the real Compose demo on isolated, disposable resources.

Run on Ubuntu with the project's .venv interpreter. Output contains measurements,
versions and safe outcomes only. Input passwords are generated inside this run.
"""

import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import platform
from secrets import token_hex
from statistics import mean, median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
import postgres_demo_docker as demo


HTTP_PROBE = """
import csv
import hashlib
import json
import sys
from time import perf_counter_ns
from client.delivery import DeliveryError
from client.fetch_secret import Config, RetryableError, fetch_secret

series = json.load(sys.stdin)
writer = csv.writer(sys.stdout)
writer.writerow(("series", "secret_bytes", "request", "elapsed_ns", "outcome"))
for case in series:
    config = Config(name=case["name"], attempts=1)
    for index in range(case["warmup"] + case["count"]):
        started = perf_counter_ns()
        try:
            value, version = fetch_secret(config)
        except (DeliveryError, RetryableError) as exc:
            elapsed = perf_counter_ns() - started
            outcome = type(exc).__name__
        else:
            elapsed = perf_counter_ns() - started
            correct = (version == 1 and len(value) == case["bytes"]
                       and hashlib.sha256(value).hexdigest() == case["fingerprint"])
            outcome = "ok" if correct else "unexpected_response"
            del value
        if index < case["warmup"]:
            if outcome != "ok":
                raise RuntimeError("HTTP warm-up request failed")
        else:
            writer.writerow((case["label"], case["bytes"],
                             index + 1 - case["warmup"], elapsed, outcome))
"""

CRYPTO_PROBE = """
import csv
from pathlib import Path
from secrets import token_hex
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from app.crypto import AES_KEY_SIZE, DEFAULT_ITERATIONS, derive_kek, generate_salt
from app.state import VaultState

def collect(label, prepare, operation, validate, writer):
    for index in range(33):
        input_value = prepare()
        started = perf_counter_ns()
        result = operation(input_value)
        elapsed = perf_counter_ns() - started
        validate(result)
        if index >= 3:
            writer.writerow((label, index - 2, elapsed))

password = token_hex(32)
writer = csv.writer(sys.stdout)
writer.writerow(("operation", "sample", "elapsed_ns"))

def validate_kek(result):
    assert len(result) == AES_KEY_SIZE

collect("derive_kek", generate_salt, lambda salt: derive_kek(password, salt, DEFAULT_ITERATIONS),
        validate_kek, writer)
with TemporaryDirectory(prefix="csm-unseal-measurement-") as directory:
    vault = VaultState(Path(directory) / "secrets.db")
    vault.initialize(password)
    def validate_unseal(_):
        assert vault.status == "UNSEALED"
    collect("unseal", vault.seal, lambda _: vault.unseal(password), validate_unseal, writer)
"""

MANAGER_INFO = """
import json, os, platform, sqlite3, ssl
from importlib.metadata import version
from app.crypto import AES_KEY_SIZE, DEFAULT_ITERATIONS, NONCE_SIZE, SALT_SIZE, TAG_SIZE
data = {name: version(name) for name in ("fastapi", "uvicorn", "cryptography")}
data.update(python=platform.python_version(), sqlite=sqlite3.sqlite_version,
            openssl_python=ssl.OPENSSL_VERSION, logical_cpus=len(os.sched_getaffinity(0)),
            pbkdf2_iterations=DEFAULT_ITERATIONS, salt_bytes=SALT_SIZE, key_bytes=AES_KEY_SIZE,
            nonce_bytes=NONCE_SIZE, tag_bytes=TAG_SIZE, algorithm="PBKDF2-HMAC-SHA256")
print(json.dumps(data))
"""

SEED_PROBE = """
import json, sys
from app.admin import SOCKET_PATH
from app.cli import exchange
for operation in json.load(sys.stdin):
    if not exchange(SOCKET_PATH, operation)["ok"]:
        raise RuntimeError("Synthetic study record was rejected")
"""


def call_stdin(args, payload):
    return subprocess.run(
        [*demo.COMPOSE, *args], input=json.dumps(payload).encode(),
        cwd=demo.ROOT, env=demo.ENV, capture_output=True, check=True,
    ).stdout


def sample_case(label, name, value, *, warmup, count):
    return dict(label=label, name=name, bytes=len(value), warmup=warmup, count=count,
                fingerprint=hashlib.sha256(value).hexdigest())


def latency_summary(durations):
    ordered = sorted(durations)
    if not ordered:
        return {}
    return {
        "min_ms": ordered[0] / 1e6,
        "max_ms": ordered[-1] / 1e6,
        "mean_ms": mean(ordered) / 1e6,
        "median_ms": median(ordered) / 1e6,
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1] / 1e6,
    }


def measure_latency(output, password):
    client_args = ("run", "--rm", "-T", "--no-deps", "--entrypoint", "python",
                   demo.AUTHORIZED, "-c", HTTP_PROBE)
    main = sample_case("primary", "DB_PASSWORD", password, warmup=10, count=100)
    primary = call_stdin(client_args, [main])
    output.joinpath("secret-latency.csv").write_bytes(primary)
    cases = []
    operations = []
    for size in (32, 256, 1024, 8192):
        name = f"BENCH_{size}"
        value = token_hex(size // 2).encode()
        cases.append(sample_case(f"size_{size}", name, value, warmup=10, count=30))
        operations.extend((
            {"op": "secret.create", "name": name, "value": value.decode()},
            {"op": "policy.grant", "name": name, "service_id": "shop-client"},
        ))
    call_stdin(("exec", "-T", "manager", "python", "-c", SEED_PROBE), operations)
    synthetic = call_stdin(client_args, cases)
    output.joinpath("secret-size-latency.csv").write_bytes(synthetic)
    reader = csv.DictReader(primary.decode().splitlines() + synthetic.decode().splitlines()[1:])
    rows = list(reader)
    summary = {}
    for case in (main, *cases):
        subset = [row for row in rows if row["series"] == case["label"]]
        demo.require(len(subset) == case["count"], "Unexpected number of HTTP measurements")
        good = [int(row["elapsed_ns"]) for row in subset if row["outcome"] == "ok"]
        summary[case["label"]] = dict(
            secret_bytes=case["bytes"], warmups=case["warmup"], requests=len(subset), ok=len(good),
            errors=len(subset) - len(good), success_percent=100 * len(good) / len(subset),
            **latency_summary(good),
        )
    return summary


def measure_crypto(output):
    raw = demo.stack("exec", "-T", "manager", "python", "-c", CRYPTO_PROBE).stdout
    output.joinpath("pbkdf2-latency.csv").write_bytes(raw)
    rows = list(csv.DictReader(raw.decode().splitlines()))
    summary = {}
    for operation in ("derive_kek", "unseal"):
        samples = [int(row["elapsed_ns"]) for row in rows if row["operation"] == operation]
        demo.require(len(samples) == 30, "Unexpected number of cryptographic measurements")
        summary[operation] = {"samples": len(samples), "warmups": 3, **latency_summary(samples)}
    return summary


def environment(host_info, initially_dirty):
    def text(*args):
        return demo.run(*args).stdout.decode(errors="replace").strip()

    cpuinfo = Path("/proc/cpuinfo").read_text().splitlines()
    meminfo = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    release = platform.freedesktop_os_release()
    client = demo.stack("run", "--rm", "-T", "--no-deps", "--entrypoint", "python", demo.AUTHORIZED,
                        "-c", "import platform, psycopg; print(platform.python_version(), psycopg.__version__)")
    python_client, psycopg = client.stdout.decode().split()
    return {
        "date_moscow": demo.run("date", "+%F").stdout.decode().strip(),
        "commit": text("git", "rev-parse", "HEAD"),
        "uncommitted_changes_at_start": initially_dirty,
        "host": host_info,
        "wsl_linux": {
            "distribution": release["PRETTY_NAME"], "kernel": platform.release(),
            "cpu": next(line.partition(":")[2].strip() for line in cpuinfo if line.startswith("model name")),
            "logical_cpus": len(os.sched_getaffinity(0)),
            "memory_total_kib": int(meminfo["MemTotal"].split()[0]),
            "memory_available_kib": int(meminfo["MemAvailable"].split()[0]),
            "openssl": text("openssl", "version"), "python": platform.python_version(),
            "pytest": text(sys.executable, "-m", "pytest", "--version"),
        },
        "docker": {
            "engine": text("docker", "version", "--format", "{{.Server.Version}}"),
            "compose": text("docker", "compose", "version", "--short"),
            "nginx": demo.stack("exec", "-T", "gateway", "nginx", "-v").stderr.decode().strip(),
            "postgresql": demo.sql("SHOW server_version;").decode(),
            "python_client": python_client, "psycopg": psycopg,
        },
        "manager": json.loads(demo.stack("exec", "-T", "manager", "python", "-c", MANAGER_INFO).stdout),
    }


def administrative_failure(args, inputs, message, markers):
    command = [*demo.COMPOSE, "exec", "manager", "python", "-m", "app.cli", *args]
    code, output = demo.interactive(command, inputs, env=demo.ENV)
    demo.check_bytes(output, markers, "CLI failure")
    demo.require(code == 1 and message.encode() in output, "Unexpected CLI failure")


def experiment(directory, output, host_info):
    project = "csm-benchmark-test"
    demo.PROJECT = project
    demo.COMPOSE = ("docker", "compose", "-p", project, "-f", "compose.yaml")
    demo.ENV.update(CSM_PKI_DIR=str(directory / "local/pki"),
                    CSM_BACKEND_SUBNET="172.30.248.0/29", CSM_GATEWAY_IP="172.30.248.2",
                    COMPOSE_PROFILES="", TZ="Europe/Moscow")
    for resource, args in (("containers", ("ps", "-aq")), ("volumes", ("volume", "ls", "-q")),
                           ("networks", ("network", "ls", "-q"))):
        existing = demo.run("docker", *args, "--filter", f"label=com.docker.compose.project={project}").stdout
        demo.require(not existing.strip(), f"Benchmark project already has {resource}")
    dirty = bool(demo.run("git", "status", "--porcelain").stdout)
    master, password, wrong, wrong_master = (token_hex(16).encode() for _ in range(4))
    markers = (master, password, wrong, wrong_master)
    init = ((demo.PASSWORD, master), (demo.CONFIRM_PASSWORD, master))
    unlock = ((demo.PASSWORD, master),)
    input_value = ((demo.VALUE, password), (demo.CONFIRM_VALUE, password))
    update_value = ((demo.VALUE, wrong), (demo.CONFIRM_VALUE, wrong))
    containers = []
    observations = []

    def timed(label, commands, prompts, operation, *args, **kwargs):
        started = perf_counter_ns()
        result = operation(*args, **kwargs)
        elapsed = perf_counter_ns() - started
        observations.append({"operation": label, "commands": commands,
                             "prompts": prompts, "elapsed_ns": elapsed})
        print(f"{label}: {elapsed / 1e9:.3f} s", flush=True)
        return result

    def cli(*args, **kwargs):
        return demo.cli(*args, markers=markers, **kwargs)

    def start(*options):
        return demo.stack("up", "-d", "--wait", *options, "manager", "gateway", demo.POSTGRES)

    def application(label, *, service=demo.AUTHORIZED, **kwargs):
        return demo.application(service, label, containers, markers, **kwargs)

    try:
        timed("test_pki", 2, 8, demo.create_test_pki, directory)
        timed("image_build", 1, 0, demo.stack, "--profile", "demo", "build")
        timed("first_start", 1, 0, start)
        demo.require(demo.status() == "UNINITIALIZED", "Benchmark requires a fresh Manager")
        timed("postgres_setup_and_replay_check", 2, 2, demo.configure_pg_password, password, markers)
        timed("initialize", 1, 2, cli, "initialize", inputs=init)
        demo.require(demo.status() == "SEALED", "Initialize should leave Manager sealed")
        timed("unseal", 1, 1, cli, "unseal", inputs=unlock)
        timed("secret_create", 1, 2, cli, "secret", "create", "DB_PASSWORD", inputs=input_value)
        timed("register_shop", 1, 0, cli, "service", "register", "shop-client")
        timed("register_other", 1, 0, cli, "service", "register", "other-client")
        timed("grant_acl", 1, 0, cli, "policy", "grant", "shop-client", "DB_PASSWORD")
        timed("authorized_app", 3, 0, application, "allowed",
              expected=demo.SUCCESS, value=password, version=1)
        timed("unauthorized_app", 3, 0, application, "denied", service=demo.UNAUTHORIZED,
              expected=b"HTTP 403", absent=True)
        timed("read_audit", 1, 0, cli, "audit", "list", "--limit", "10")

        output.joinpath("environment.json").write_text(json.dumps(environment(host_info, dirty), indent=2) + "\n")
        http = measure_latency(output, password)
        crypto = measure_crypto(output)
        summary = {"p95": "nearest-rank", "http": http, "crypto": crypto}
        output.joinpath("summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary), flush=True)

        timed("reject_reinitialize", 1, 2, administrative_failure, ("initialize",), init,
              "Операция уже выполнена или запись уже существует.", markers)
        timed("seal", 1, 0, cli, "seal")
        timed("reject_wrong_master", 1, 1, administrative_failure, ("unseal",),
              ((demo.PASSWORD, wrong_master),), "Неверный мастер-пароль.", markers)
        demo.require(demo.status() == "SEALED", "Wrong password unlocked the benchmark Manager")
        timed("sealed_client", 3, 0, application, "sealed", expected=b"HTTP 503", absent=True)
        timed("manual_unseal", 1, 1, cli, "unseal", inputs=unlock)
        timed("secret_update", 1, 2, cli, "secret", "update", "DB_PASSWORD", inputs=update_value)
        timed("wrong_db_password", 3, 0, application, "wrong", expected=demo.APP_ERROR)
        timed("postgres_password_change", 1, 2, demo.configure_pg_password, wrong, markers, initial=False)
        timed("run_updated_app", 3, 0, application, "updated",
              expected=demo.SUCCESS, value=wrong, version=2)
        timed("postgres_stop", 1, 0, demo.stack, "stop", demo.POSTGRES)
        timed("unavailable_database", 3, 0, application, "offline", expected=demo.APP_ERROR)
        timed("recreate", 1, 0, start, "--force-recreate")
        demo.require(demo.status() == "SEALED", "Benchmark Manager automatically unsealed")
        timed("unseal_after_recreate", 1, 1, cli, "unseal", inputs=unlock)
        timed("run_recreated_app", 3, 0, application, "recreated",
              expected=demo.SUCCESS, value=wrong, version=2)
        with output.joinpath("usability.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=("operation", "commands", "prompts", "elapsed_ns"))
            writer.writeheader()
            writer.writerows(observations)
        return all(case["errors"] == 0 for case in http.values())
    finally:
        for container in containers:
            demo.run("docker", "rm", "-f", container, check=False)
        demo.stack("down", "--volumes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="empty directory for this run")
    parser.add_argument("--host-info", type=Path, help="optional nonsecret JSON with Windows and WSL versions")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error("output directory must be empty")
    host_info = json.loads(args.host_info.read_text()) if args.host_info else {}
    with TemporaryDirectory(prefix="csm-benchmark-pki-") as directory:
        return 0 if experiment(Path(directory), output, host_info) else 1


if __name__ == "__main__":
    sys.exit(main())
