
import os
import sqlite3

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.state import VaultState


def create_app(vault: VaultState | None = None) -> FastAPI:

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

        try:
            yield
        finally:
            app.state.vault.seal()

    app = FastAPI(
        title="Container Secret Manager",
        description="Secure storage and delivery of Docker secrets",
        version="0.1.0",
        lifespan=lifespan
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


app = create_app()
