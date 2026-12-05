from fastapi.testclient import TestClient

from app.main import create_app
from app.state import VaultState


def test_identity_claim_is_explicitly_untrusted(tmp_path):
    with TestClient(create_app(VaultState(tmp_path / "vault.db"))) as client:
        for service_id in ("shop-client", "other-client"):
            response = client.get("/diagnostics/identity", headers={"X-CSM-Service-ID": service_id})
            assert response.json() == {"service_id_claim": service_id, "authenticated": False}
            assert response.headers["cache-control"] == "no-store"
        for headers in ({}, {"X-CSM-Service-ID": "unknown"},
                        {"X-CSM-Service-ID": "shop-client,other-client"}):
            assert client.get("/diagnostics/identity", headers=headers).status_code == 403
        assert client.get("/diagnostics/identity", headers=[
            ("X-CSM-Service-ID", "shop-client"), ("X-CSM-Service-ID", "other-client")
        ]).status_code == 403
        assert client.get("/v1/secrets/DB_PASSWORD", headers={"X-CSM-Service-ID": "shop-client"}).status_code == 404
