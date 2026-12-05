
import os
import sqlite3

from contextlib import asynccontextmanager, nullcontext
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.access import AccessDeniedError, AccessService, SERVICE_ID_PATTERN
from app.admin import AdminCommands, admin_socket
from app.crypto import DecryptionError
from app.database import validate_identity
from app.secrets import SecretNotFoundError, SecretSizeError
from app.state import SealedError, VaultState


def create_app(
    vault: VaultState | None = None,
    *,
    trusted_gateway_ip: str | None = None,
    admin_socket_path: str | Path | None = None,
) -> FastAPI:
    if trusted_gateway_ip is not None:
        gateway_ip = IPv4Address(trusted_gateway_ip)
        private_ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        if not any(gateway_ip in IPv4Network(network) for network in private_ranges):
            raise ValueError("Trusted gateway address must be a private IPv4 address")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if vault is not None:
            app.state.vault = vault
        else:
            db_path = Path(
                os.getenv("CSM_DB_PATH", "data/secrets.db")
            )

            db_path.parent.mkdir(parents=True, exist_ok=True)

            app.state.vault = VaultState(db_path)

        app.state.access = AccessService(app.state.vault)
        admin = (
            admin_socket(Path(admin_socket_path), AdminCommands(app.state.access))
            if admin_socket_path is not None else nullcontext()
        )
        try:
            async with admin:
                yield
        finally:
            app.state.vault.seal()

    app = FastAPI(
        title="Container Secret Manager",
        description="Secure storage and delivery of Docker secrets",
        version="0.1.0",
        lifespan=lifespan
    )

    if trusted_gateway_ip is not None:
        @app.get("/v1/secrets/{name}", include_in_schema=False)
        def read_secret(name: str, request: Request):
            headers = {"Cache-Control": "no-store"}
            peer = request.client
            identities = request.headers.getlist("x-csm-service-id")
            # Uvicorn must pass the TCP peer unchanged. Forwarded headers are disabled.
            if (
                peer is None or peer.host != str(gateway_ip)
                or "x-forwarded-for" in request.headers
                or len(identities) != 1 or not SERVICE_ID_PATTERN.fullmatch(identities[0])
            ):
                return JSONResponse({"detail": "Access denied"}, 403, headers)

            try:
                validate_identity(name, 1)
            except ValueError:
                return JSONResponse({"detail": "Invalid secret name"}, 400, headers)

            access = request.app.state.access
            try:
                secret = access.read(identities[0], name, uuid4().hex, with_version=True)
            except AccessDeniedError:
                return JSONResponse({"detail": "Access denied"}, 403, headers)
            except SecretNotFoundError:
                return JSONResponse({"detail": "Secret not found"}, 404, headers)
            except SealedError:
                return JSONResponse({"detail": "Vault is closed"}, 503, headers)
            except SecretSizeError:
                return JSONResponse({"detail": "Secret exceeds the delivery limit"}, 409, headers)
            except (sqlite3.Error, DecryptionError, ValueError, TypeError):
                return JSONResponse({"detail": "Secret unavailable"}, 500, headers)

            return JSONResponse(
                {"name": name, "value": secret.value, "version": secret.version},
                headers=headers,
            )

    @app.get("/diagnostics/identity", include_in_schema=False)
    def diagnostic_identity(request: Request):
        # This is an untrusted diagnostic claim, never an authorization input.
        # A header alone cannot prove that the request came from the gateway.
        values = request.headers.getlist("x-csm-service-id")
        if len(values) != 1 or values[0] not in {"shop-client", "other-client"}:
            return JSONResponse(status_code=403, content={"detail": "Invalid identity claim"})
        return JSONResponse(
            content={"service_id_claim": values[0], "authenticated": False},
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/health/live")
    def health_live():
        return {
            "status": "alive"
        }

    @app.get("/health/ready")
    def health_ready(request: Request):
        vault_state = request.app.state.vault

        try:
            status = vault_state.status
        except sqlite3.Error:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "reason": "storage_unavailable"
                }
            )

        if status != "UNSEALED":
            return JSONResponse(
                status_code=503,
                content={
                    "status": "not_ready",
                    "vault_state": status
                }
            )

        return {
            "status": "ready",
            "vault_state": status
        }

    return app


app = create_app(
    trusted_gateway_ip=os.getenv("CSM_TRUSTED_GATEWAY_IP"),
    admin_socket_path=os.getenv("CSM_ADMIN_SOCKET"),
)
