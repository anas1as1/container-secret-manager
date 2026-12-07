"""Same-origin boundary, bounded form parsing and response headers."""

from secrets import compare_digest
from urllib.parse import parse_qsl

from fastapi import HTTPException, Request


HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # no-referrer makes browsers send Origin: null with ordinary HTML POST forms.
    "Referrer-Policy": "strict-origin",
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
}
MAX_FORM_BYTES = 64 * 1024


def valid_origin(request, port):
    hosts = request.headers.getlist("host")
    allowed = {f"localhost:{port}", f"127.0.0.1:{port}"} if port != 443 else {
        "localhost", "localhost:443", "127.0.0.1", "127.0.0.1:443",
    }
    if len(hosts) != 1 or hosts[0] not in allowed or request.url.scheme != "https":
        return False
    origin = "https://" + hosts[0].removesuffix(":443") if port == 443 else "https://" + hosts[0]
    return request.method in {"GET", "HEAD"} or request.headers.getlist("origin") == [origin]


async def read_form(request: Request, csrf):
    types = request.headers.getlist("content-type")
    if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Ожидается защищённая HTML-форма.")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_FORM_BYTES:
            raise HTTPException(413, "Форма превышает допустимый размер.")
        body.extend(chunk)
    try:
        pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True,
                          errors="strict", max_num_fields=12)
    except ValueError:
        raise HTTPException(400, "Не удалось прочитать форму.") from None
    fields = dict(pairs)
    if len(fields) != len(pairs) or not compare_digest(fields.pop("csrf", "").encode(), csrf.encode()):
        raise HTTPException(403, "Форма устарела. Обнови страницу и повтори действие.")
    return fields
