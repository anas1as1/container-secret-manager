"""Start the loopback-published HTTPS listener with one session-owning worker."""

import ssl

import uvicorn

from admin_web.main import create_app


def main():
    config = uvicorn.Config(
        create_app(), host="0.0.0.0", port=8444, workers=1, proxy_headers=False,
        ssl_certfile="/tls/admin-web.crt", ssl_keyfile="/tls/admin-web.key",
        access_log=False, server_header=False, limit_concurrency=24,
    )
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
