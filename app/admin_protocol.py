"""Transport shared by Manager and its local administrative clients."""

import json
import os
import socket
import struct


SOCKET_PATH = "/run/csm-admin/admin.sock"
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 256 * 1024


def frame(message):
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def peer_uid(sock):
    credential = struct.Struct("3i")
    _, uid, _ = credential.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credential.size))
    return uid


def exchange(path, request):
    payload = frame(request)
    if len(payload) > MAX_REQUEST:
        raise ValueError("Слишком большой запрос.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(20)
        conn.connect(path)
        if peer_uid(conn) != os.geteuid():
            raise OSError("Untrusted socket owner")
        conn.sendall(payload)
        with conn.makefile("rb") as stream:
            response = stream.readline(MAX_RESPONSE + 1)
    if len(response) > MAX_RESPONSE or not response.endswith(b"\n"):
        raise OSError("Invalid Manager response")
    try:
        reply = json.loads(response)
    except (ValueError, RecursionError):
        raise OSError("Invalid Manager response") from None
    if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
        raise OSError("Invalid Manager response")
    return reply
