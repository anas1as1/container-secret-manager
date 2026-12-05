"""Verify the ordinary Docker Manager using the real interactive administration CLI."""

import errno
import json
import os
import pty
from secrets import token_hex
import select
import subprocess
import termios
import time

from secret_api_docker import ROOT, check_images, client, keypair, require


PROJECT = "csm-admin-test"
COMPOSE = ("docker", "compose", "-p", PROJECT, "-f", "compose.isolation.yaml")
ENV = dict(os.environ, CSM_BACKEND_SUBNET="172.30.253.0/29", CSM_GATEWAY_IP="172.30.253.2")
PASSWORD = "Мастер-пароль: "
CONFIRM_PASSWORD = "Повтори мастер-пароль: "
VALUE = "Значение секрета: "
CONFIRM_VALUE = "Повтори значение секрета: "


def run(*args, check=True):
    return subprocess.run(args, cwd=ROOT, env=ENV, capture_output=True, check=check)


def interactive(args, inputs, *, env=ENV):
    """Wait for each getpass prompt before supplying input through an allocated TTY."""
    master, slave = pty.openpty()
    try:
        # Disable echo before spawning. Some prompts can appear just before
        # the child changes terminal settings.
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        process = subprocess.Popen(args, cwd=ROOT, env=env, stdin=slave, stdout=slave, stderr=slave)
    finally:
        os.close(slave)
    output = bytearray()
    sent = 0
    deadline = time.monotonic() + 25
    try:
        while time.monotonic() < deadline:
            if not select.select([master], [], [], 0.25)[0]:
                if process.poll() is not None:
                    break
                continue
            try:
                data = os.read(master, 8192)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            output.extend(data)
            if sent < len(inputs):
                prompt, answer = inputs[sent]
                if output.endswith(prompt.encode()):
                    os.write(master, answer + b"\n")
                    sent += 1
        code = process.wait(timeout=2)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)
    require(sent == len(inputs), "The CLI did not present every expected prompt")
    return code, output


def cli(*args, inputs=(), succeeds=True, markers=()):
    command = [*COMPOSE, "exec"]
    if not inputs:
        command.append("-T")
    command.extend(("manager", "python", "-m", "app.cli", *args))
    if inputs:
        code, output = interactive(command, inputs)
    else:
        result = run(*command, check=False)
        code, output = result.returncode, result.stdout + result.stderr
    require(all(marker not in output for marker in markers), "Sensitive input echoed in CLI")
    require((code == 0) == succeeds, f"Unexpected CLI exit for {args}")
    return output.decode()


def status():
    return json.loads(cli("status"))["status"]


def current_manager():
    return run(*COMPOSE, "ps", "-q", "manager").stdout.decode().strip()


def manager_ip(manager):
    result = json.loads(run("docker", "inspect", manager).stdout)[0]
    return result["NetworkSettings"]["Networks"][f"{PROJECT}_backend"]["IPAddress"]


def read_as_shop(manager, value, version):
    result = json.loads(client("shop", manager_ip(manager), keypair("shop-client"), project=PROJECT))
    require(result == {"name": "DB_PASSWORD", "value": value.decode(), "version": version},
            "Unexpected HTTPS response")


def deny_shop(manager):
    # The stage 8 'other' probe tests three denials, frontend isolation and closed HTTP routes.
    client("other", manager_ip(manager), keypair("shop-client"), project=PROJECT)


def check_socket(manager):
    for path, expected in {
        "/run/csm-admin": "700 10001 10001",
        "/run/csm-admin/admin.sock": "600 10001 10001",
        "/var/lib/csm": "700 10001 10001",
        "/var/lib/csm/secrets.db": "600 10001 10001",
    }.items():
        actual = run("docker", "exec", manager, "stat", "-c", "%a %u %g", path).stdout.decode().strip()
        require(actual == expected, f"Unexpected owner or mode for {path}")
    result = run(
        "docker", "exec", "--user", "10002:10002", manager, "python", "-m", "app.cli", "status",
        check=False,
    )
    require(result.returncode == 1 and "Не удалось подключиться" in result.stderr.decode(),
            "Unprivileged UID received administrative access")
    run(*COMPOSE, "exec", "-T", "gateway", "test", "!", "-e", "/run/csm-admin/admin.sock")
    info = json.loads(run("docker", "inspect", manager).stdout)[0]
    require(not info["HostConfig"]["PortBindings"], "Manager ports published on the host")
    tcp = run("docker", "exec", manager, "cat", "/proc/net/tcp", "/proc/net/tcp6").stdout.decode()
    listening = [line.split()[1] for line in tcp.splitlines()[1:]
                 if len(line.split()) >= 4 and line.split()[3] == "0A"]
    require([address for address in listening if not address.startswith("0B00007F:")] == ["00000000:1F40"],
            "Manager has a TCP listener other than the client API")
    print("K: private UDS and data modes/owner verified, foreign UID refused, no admin TCP port")


def check_leaks(manager, markers):
    gateway = run(*COMPOSE, "ps", "-q", "gateway").stdout.decode().strip()
    artifacts = [
        run("docker", "cp", f"{manager}:/var/lib/csm/.", "-").stdout,
        run("docker", "exec", manager, "cat", "/proc/1/cmdline", "/proc/1/environ").stdout,
        run("docker", "export", manager).stdout,
    ]
    for container in (manager, gateway):
        artifacts.append(run("docker", "inspect", container).stdout)
        logs = run("docker", "logs", container)
        artifacts.extend((logs.stdout, logs.stderr))
    require(all(marker not in data for marker in markers for data in artifacts),
            "A sensitive value was found outside the authorized response")
    check_images(*markers)
    print("L: password and test values absent from SQLite, logs, inspect, process args/ENV and files")


def verify():
    subprocess.run([*COMPOSE, "config", "--quiet"], cwd=ROOT, env=ENV, check=True)
    require(not run(*COMPOSE, "ps", "-aq").stdout.strip(), "Admin test project already exists")
    require(run("docker", "volume", "inspect", f"{PROJECT}_manager-data", check=False).returncode != 0,
            "Admin test volume already exists")
    password, first, second = (token_hex(32).encode() for _ in range(3))
    markers = (password, first, second)
    initialize = ((PASSWORD, password), (CONFIRM_PASSWORD, password))
    unseal = ((PASSWORD, password),)
    try:
        subprocess.run([*COMPOSE, "up", "-d", "--build", "--wait"], cwd=ROOT, env=ENV, check=True)
        run(*COMPOSE, "exec", "-T", "gateway", "nginx", "-t")
        manager = current_manager()
        require(status() == "UNINITIALIZED", "Unexpected initial state")
        print("A: ordinary Manager connected over UDS on a fresh volume")

        cli("initialize", inputs=initialize, markers=markers)
        require(status() == "SEALED", "Initialize should leave the vault sealed")
        cli("initialize", inputs=initialize, markers=markers, succeeds=False)
        print("B: initialized once and refused reinitialization")

        cli("unseal", inputs=((PASSWORD, token_hex(32).encode()),), markers=markers, succeeds=False)
        require(status() == "SEALED", "Wrong password unlocked the vault")
        cli("unseal", inputs=unseal, markers=markers)
        require(status() == "UNSEALED" and current_manager() == manager, "Unseal replaced the Manager")
        print("C, N: hidden interactive input and live Unseal through the actual CLI")

        cli("secret", "create", "DB_PASSWORD", inputs=((VALUE, first), (CONFIRM_VALUE, first)), markers=markers)
        [metadata] = json.loads(cli("secret", "list", markers=markers))
        require(metadata["version"] == 1 and "value" not in metadata, "Unexpected metadata")
        print("D: secret created, metadata has no value")
        for identity in ("shop-client", "other-client"):
            cli("service", "register", identity)
        cli("policy", "grant", "shop-client", "DB_PASSWORD")
        policy = json.loads(cli("policy", "list"))
        require(json.loads(cli("service", "list")) == [{"service_id": "other-client"},
                                                      {"service_id": "shop-client"}], "Missing services")
        print("E: both services registered, only shop-client has a policy")

        read_as_shop(manager, first, 1)
        client("other", manager_ip(manager), keypair("other-client"), project=PROJECT)
        print("F, K: shop-client gets 200; other-client gets 403, including spoofing; admin paths closed")
        cli("policy", "revoke", "shop-client", "DB_PASSWORD")
        deny_shop(manager)
        cli("policy", "grant", "shop-client", "DB_PASSWORD")
        read_as_shop(manager, first, 1)
        print("G: revoke and grant immediately changed access")

        cli("secret", "update", "DB_PASSWORD", inputs=((VALUE, second), (CONFIRM_VALUE, second)), markers=markers)
        read_as_shop(manager, second, 2)
        print("H: update returned the new value and version 2")
        cli("seal")
        client("sealed", manager_ip(manager), keypair("shop-client"), project=PROJECT)
        cli("unseal", inputs=unseal, markers=markers)
        read_as_shop(manager, second, 2)
        print("I: same process refused while sealed and resumed after Unseal")

        audit = json.loads(cli("audit", "list", "--limit", "3", markers=markers))
        require(len(audit) == 3 and audit[0]["action"] == "read", "Audit query returned unexpected rows")
        subprocess.run([*COMPOSE, "up", "-d", "--force-recreate", "--wait"], cwd=ROOT, env=ENV, check=True)
        restarted = current_manager()
        require(restarted != manager and status() == "SEALED", "New Manager did not start sealed")
        require(json.loads(cli("audit", "list", "--limit", "3", markers=markers)) == audit,
                "Audit did not persist across container replacement")
        require(json.loads(cli("policy", "list")) == policy, "Policy did not persist")
        client("sealed", manager_ip(restarted), keypair("shop-client"), project=PROJECT)
        cli("unseal", inputs=unseal, markers=markers)
        read_as_shop(restarted, second, 2)
        print("J: container replaced, data/policy/audit preserved, manual Unseal required")
        check_socket(restarted)
        check_leaks(restarted, markers)

        prompt = "Удалить все версии секрета? Введи yes: "
        cli("secret", "delete", "DB_PASSWORD", inputs=((prompt, b"no"),), succeeds=False)
        read_as_shop(restarted, second, 2)
        cli("secret", "delete", "DB_PASSWORD", inputs=((prompt, b"yes"),))
        require(json.loads(cli("secret", "list")) == [] and json.loads(cli("policy", "list")) == [],
                "Deletion did not remove the secret and its policy")
        deny_shop(restarted)
        print("M: cancellation preserved the secret; confirmation deleted it and its policy")
    finally:
        subprocess.run([*COMPOSE, "down", "--volumes"], cwd=ROOT, env=ENV, check=True)


if __name__ == "__main__":
    verify()
