#!/usr/bin/env python3
"""Verify the running compose.isolation.yaml stack from Docker and the host."""

import errno
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PKI = Path(os.environ.get("CSM_PKI_DIR", ROOT / "local/pki"))
PROJECT = os.getenv("CSM_ISOLATION_PROJECT", "csm-isolation")
COMPOSE = ("docker", "compose", "-p", PROJECT, "-f",
           os.getenv("CSM_ISOLATION_COMPOSE", "compose.isolation.yaml"))
DIAGNOSTIC = "/diagnostics/identity"


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def blocked(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            raise RuntimeError(f"Unexpected TCP connection to {host}:{port}")
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        if exc.errno not in {errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH}:
            raise
        return exc.strerror


def check_host_backend_http(manager_ip, manager_id):
    connection = http.client.HTTPConnection(manager_ip, 8000, timeout=4)
    try:
        connection.connect()
    except (TimeoutError, ConnectionError) as exc:
        return f"TCP failed ({type(exc).__name__})"
    except OSError as exc:
        if exc.errno not in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
            raise
        return exc.strerror

    try:
        # WSL2 can report a connected socket before the destination sees a session.
        listener = socket.inet_aton(manager_ip)[::-1].hex().upper() + ":1F40"
        table = command("docker", "exec", manager_id, "cat", "/proc/net/tcp")
        established = any(
            cols[1] == listener and cols[3] == "01"
            for line in table.splitlines()[1:] if (cols := line.split())
        )
        connection.request("GET", "/health/live")
        response = connection.getresponse()
        raise RuntimeError(f"Backend responded directly to host with HTTP {response.status}")
    except (TimeoutError, ConnectionError) as exc:
        return (f"host TCP reported connected, Manager saw established={established}, "
                f"no HTTP response ({type(exc).__name__})")
    finally:
        connection.close()


def request(context, path=DIAGNOSTIC, method="GET", headers=()):
    conn = http.client.HTTPSConnection("gateway", 8443, context=context, timeout=5)
    try:
        conn.putrequest(method, path)
        for value in headers:
            conn.putheader("X-CSM-Service-ID", value)
        conn.endheaders()
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def frontend_client(scenario, manager_ip):
    context = ssl.create_default_context(cafile="/pki/ca.crt")
    if scenario != "no-certificate":
        context.load_cert_chain("/pki/client.crt", "/pki/client.key")

    if scenario in {"shop-client", "other-client"}:
        status, body = request(context)
        require(status == 200 and json.loads(body) == {
            "service_id_claim": scenario, "authenticated": False,
        }, f"Unexpected identity for {scenario}")
        print(f"{scenario}: HTTP 200, identity matches certificate")
        if scenario == "other-client":
            for claims in [("shop-client",), ("shop-client", "other-client", "shop-client")]:
                require(request(context, headers=claims) == (status, body),
                        "A client header changed the certificate identity")
            print("C: single and conflicting identity headers discarded")
            try:
                socket.getaddrinfo("manager", 8000, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                require(exc.errno in {socket.EAI_NONAME, socket.EAI_NODATA, socket.EAI_AGAIN},
                        f"Unexpected DNS failure: {exc}")
            else:
                raise RuntimeError("Manager is visible in frontend DNS")
            print(f"D: frontend could not resolve manager; direct TCP {manager_ip}:8000 blocked ({blocked(manager_ip, 8000)})")
            for path, method in [("/admin/unseal", "POST"), ("/admin/secrets", "GET"),
                                 ("/docs", "GET"), ("/openapi.json", "GET")]:
                require(request(context, path, method)[0] == 404, f"Unexpected access to {path}")
            print("G: admin and documentation routes returned HTTP 404")
    else:
        # This NGINX configuration can reject a client certificate at the HTTP layer.
        status, body = request(context, "/v1/secrets/DB_PASSWORD")
        expected = (b"No required SSL certificate was sent" if scenario == "no-certificate"
                    else b"The SSL certificate error")
        require(status == 400 and expected in body, f"Unexpected {scenario} response: {status}")
        print(f"F: {scenario} rejected with HTTP 400 ({expected.decode()})")


def inspect(kind, name):
    return json.loads(command("docker", kind, "inspect", name))[0]


def run_client(frontend, manager_ip, scenario, cert=None, key=None):
    mounts = [(Path(__file__).resolve(), "/scripts/test_isolation.py"), (PKI / "ca.crt", "/pki/ca.crt")]
    if cert is not None:
        mounts += [(cert, "/pki/client.crt"), (key, "/pki/client.key")]
    args = ["docker", "run", "--rm", "--network", frontend]
    for source, target in mounts:
        args += ["--mount", f"type=bind,src={source},dst={target},readonly"]
    subprocess.run([*args, "python:3.12-slim", "python", "/scripts/test_isolation.py",
                    scenario, manager_ip], cwd=ROOT, check=True)


def check_images(*images):
    for image in images:
        config = inspect("image", image)["Config"]
        require(not any(
            name.partition("=")[0].endswith(("PASSWORD", "PASSPHRASE", "TOKEN"))
            for name in config.get("Env") or []
        ), f"Credential variable found in {image}")
        paths = command(
            "docker", "run", "--rm", "--network", "none", "--user", "0:0", "--entrypoint", "find",
            image, "/", "-xdev", "-type", "f", "(",
            "-name", "*.db", "-o", "-name", "*.sqlite", "-o", "-name", "*.sqlite3",
            "-o", "-name", "ca.key", "-o", "-name", "gateway.key",
            "-o", "-name", "shop-client.key", "-o", "-name", "other-client.key", ")",
        )
        require(not paths, f"Unexpected local database or PKI key in {image}: {paths}")
        print(f"Image {image}: no local database or PKI key files found")


def host_checks():
    gateway_id = command(*COMPOSE, "ps", "-q", "gateway")
    manager_id = command(*COMPOSE, "ps", "-q", "manager")
    gateway = inspect("container", gateway_id)
    manager = inspect("container", manager_id)
    frontend = f"{PROJECT}_frontend"
    backend = f"{PROJECT}_backend"
    require(set(gateway["NetworkSettings"]["Networks"]) == {frontend, backend},
            "Gateway must be attached only to frontend and backend")
    require(set(manager["NetworkSettings"]["Networks"]) == {backend},
            "Manager must be attached only to backend")
    front, back = inspect("network", frontend), inspect("network", backend)
    require(front["Driver"] == back["Driver"] == "bridge", "Unexpected network driver")
    for network in (front, back):
        require(network["Internal"] and network["Options"].get(
            "com.docker.network.bridge.gateway_mode_ipv4") == "isolated",
            f"Isolation missing on {network['Name']}")
    require(set(front["Containers"]) == {gateway["Id"]}, "Unexpected frontend members before probes")
    require(set(back["Containers"]) == {manager["Id"], gateway["Id"]}, "Unexpected backend members")
    require(manager["State"]["Health"]["Status"] == "healthy", "Manager is not healthy")
    require(not manager["NetworkSettings"]["Networks"][backend]["GlobalIPv6Address"],
            "Unexpected Manager IPv6 address")
    manager_ip = manager["NetworkSettings"]["Networks"][backend]["IPAddress"]
    print(f"H: frontend gateway only before probes; backend gateway + healthy manager ({manager_ip})")

    require(not manager["HostConfig"]["PortBindings"], "Manager has a published port")
    require(not gateway["HostConfig"]["PortBindings"], "Gateway has a published port")
    print(f"E: no Manager port mappings; host localhost:8000 blocked ({blocked('127.0.0.1', 8000)}); "
          f"host direct backend probe: {check_host_backend_http(manager_ip, manager_id)}")

    mounts = {mount["Destination"]: mount["RW"] for mount in gateway["Mounts"]}
    require(mounts == dict.fromkeys((
        "/etc/nginx/nginx.conf", "/etc/nginx/pki/gateway.crt",
        "/etc/nginx/pki/gateway.key", "/etc/nginx/pki/ca.crt",
    ), False), "Unexpected or writable Gateway mounts")
    subprocess.run([*COMPOSE, "exec", "-T", "gateway", "nginx", "-t"], cwd=ROOT, check=True)
    check_images(manager["Image"], gateway["Image"])

    for identity in ("shop-client", "other-client"):
        directory = PKI / "clients" / identity
        run_client(frontend, manager_ip, identity, directory / f"{identity}.crt", directory / f"{identity}.key")
    run_client(frontend, manager_ip, "no-certificate")
    with tempfile.TemporaryDirectory(prefix="csm-untrusted-") as directory:
        key, cert = Path(directory) / "client.key", Path(directory) / "client.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-noenc", "-days", "1", "-subj", "/CN=shop-client",
                        "-addext", "extendedKeyUsage=clientAuth",
                        "-keyout", key, "-out", cert], cwd=ROOT, check=True, capture_output=True)
        run_client(frontend, manager_ip, "untrusted-certificate", cert, key)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        host_checks()
    else:
        frontend_client(*sys.argv[1:])
