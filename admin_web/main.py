"""Server-rendered local administrative interface."""

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.concurrency import run_in_threadpool

from admin_web.auth import CREDENTIAL_PATH, authenticate, read_verifier
from admin_web.manager_client import ManagerClient, ManagerError
from admin_web.sessions import AUTH_TTL, COOKIE, LOGIN_TTL, AttemptWindow, Sessions
from admin_web.views import PAGES, STATUS_NAMES, load_page
from admin_web.web_security import HEADERS, read_form, valid_origin


ROOT = Path(__file__).parent
TEMPLATES = Environment(loader=FileSystemLoader(ROOT / "templates"), autoescape=select_autoescape(("html",)))
STATIC = {"/static/css/panel.css", "/static/js/panel.js", "/static/icons/panel.svg",
          "/static/icons/favicon.svg", "/favicon.ico"}
LOGIN_ERROR = "Неверное имя или пароль."
THROTTLED = "Слишком много попыток. Повтори через минуту."
MANAGER_ERRORS = {
    "unavailable": (503, "Manager недоступен. Проверь состояние контейнера."),
    "storage_unavailable": (503, "Manager не может открыть хранилище данных."),
    "invalid_password": (400, "Неверный мастер-пароль."),
    "conflict": (409, "Запись уже существует или операция уже выполнена."),
    "vault_closed": (409, "Хранилище закрыто. Сначала выполни Unseal."),
    "not_found": (404, "Запись уже недоступна."),
    "invalid_secret_size": (400, "Значение должно занимать от 1 до 8192 байт UTF-8."),
    "invalid_request": (400, "Проверь поля формы и состояние хранилища."),
    "response_too_large": (503, "Список слишком велик для одного ответа Manager."),
}

ACTIONS = {
    ("vault", "initialize"): ("initialize", ("password", "confirmation"), "Хранилище инициализировано и закрыто."),
    ("vault", "unseal"): ("unseal", ("password",), "Хранилище разблокировано."),
    ("vault", "seal"): ("seal", ("confirm",), "Хранилище закрыто для новой выдачи."),
    ("secrets", "create"): ("secret.create", ("name", "value", "confirm"), "Секрет создан."),
    ("secrets", "update"): ("secret.update", ("name", "value"), "Новая версия сохранена."),
    ("secrets", "delete"): ("secret.delete", ("name", "confirm"), "Секрет и его политики удалены."),
    ("services", "register"): ("service.register", ("service_id",), "Сервис зарегистрирован."),
    ("policies", "grant"): ("policy.grant", ("service_id", "name"), "Чтение разрешено."),
    ("policies", "revoke"): ("policy.revoke", ("service_id", "name", "confirm"), "Отзыв политики запрещает последующее "
                            "получение секрета, но не удаляет ранее доставленные копии."),
}


def html(template, *, status_code=200, **context):
    return HTMLResponse(TEMPLATES.get_template(template).render(
        pages=PAGES, status_names=STATUS_NAMES, **context
    ), status_code=status_code)


def cookie(response, token, lifetime):
    response.set_cookie(COOKIE, token, max_age=lifetime, path="/", secure=True, httponly=True, samesite="strict")
    return response


def logged_out(response):
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


def form_payload(operation, fields, required):
    if set(fields) != set(required):
        raise HTTPException(400, "Проверь поля формы.")
    if "confirm" in fields and fields.pop("confirm") != "yes":
        raise HTTPException(400, "Подтверди действие.")
    if operation == "secret.delete":
        fields["confirm"] = True
    if operation == "initialize":
        if fields.pop("confirmation") != fields["password"]:
            raise HTTPException(400, "Мастер-пароли не совпадают.")
        if len(fields["password"]) < 12:
            raise HTTPException(400, "Мастер-пароль должен содержать минимум 12 символов.")
    if operation in {"initialize", "unseal"} and len(fields["password"].encode()) > 1024:
        raise HTTPException(400, "Мастер-пароль должен занимать до 1024 байт UTF-8.")
    return fields


def create_app(*, manager=None, credential_path=CREDENTIAL_PATH, clock=None, port=None):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    manager = manager if manager is not None else ManagerClient()
    port = port if port is not None else int(os.getenv("CSM_WEB_PORT", "8444"))
    timing = {"clock": clock} if clock is not None else {}
    sessions = Sessions(**timing)
    login_attempts = AttemptWindow(**timing)
    unseal_attempts = AttemptWindow(**timing)

    async def current_verifier():
        return await run_in_threadpool(read_verifier, credential_path)

    async def authenticated(request):
        verifier = await current_verifier()
        if verifier:
            return sessions.find(request.cookies.get(COOKIE), revision=verifier.revision)
        return None

    @app.middleware("http")
    async def protect(request, call_next):
        try:
            if not valid_origin(request, port):
                response = html("message.html", status_code=403, error="Запрос отклонён. Открой локальный HTTPS-адрес панели.")
            elif request.url.path in STATIC or request.url.path == "/login":
                response = await call_next(request)
            else:
                request.state.session = await authenticated(request)
                if request.state.session is None:
                    response = logged_out(RedirectResponse("/login", status_code=303)) if request.method == "GET" else logged_out(
                        html("message.html", status_code=401, error="Войди в панель, чтобы выполнить действие.")
                    )
                else:
                    response = await call_next(request)
        except Exception:
            response = html("message.html", status_code=503, error="Панель временно недоступна. Повтори позже.")
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(HTTPException)
    async def safe_error(request, exc):
        response = html("message.html", status_code=exc.status_code, error=exc.detail)
        if exc.headers:
            response.headers.update(exc.headers)
        return response

    app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

    @app.get("/favicon.ico")
    async def favicon():
        return RedirectResponse("/static/icons/favicon.svg")

    @app.get("/login")
    async def login_page(request: Request):
        if await authenticated(request):
            return RedirectResponse("/", status_code=303)
        token = request.cookies.get(COOKIE)
        session = sessions.find(token)
        if session is None:
            token, session = sessions.anonymous()
        return cookie(html("login.html", csrf=session.csrf, ready=bool(await current_verifier())), token, LOGIN_TTL)

    @app.post("/login")
    async def login(request: Request):
        token = request.cookies.get(COOKIE)
        session = sessions.find(token)
        if session is None:
            raise HTTPException(403, "Форма входа устарела. Снова открой страницу входа.")
        fields = await read_form(request, session.csrf)
        if set(fields) != {"username", "password"}:
            raise HTTPException(400, "Проверь поля формы.")
        if not login_attempts.admit():
            return html("login.html", status_code=429, csrf=session.csrf, ready=True, error=THROTTLED)
        verifier = await current_verifier()
        if not await run_in_threadpool(authenticate, verifier, fields["username"], fields["password"]):
            return html("login.html", status_code=401, csrf=session.csrf, ready=bool(verifier), error=LOGIN_ERROR)
        if verifier != await current_verifier():
            raise HTTPException(403, "Учётная запись изменилась. Снова открой страницу входа.")
        fresh = sessions.promote(token, session.csrf, verifier.revision)
        if fresh is None:
            raise HTTPException(403, "Форма входа устарела. Снова открой страницу входа.")
        return cookie(RedirectResponse("/", status_code=303), fresh[0], AUTH_TTL)

    async def authenticated_form(request):
        fields = await read_form(request, request.state.session.csrf)
        if await authenticated(request) is not request.state.session:
            raise HTTPException(401, "Сессия истекла. Войди снова.")
        return fields

    @app.post("/logout")
    async def logout(request: Request):
        if await authenticated_form(request):
            raise HTTPException(400, "Не удалось завершить сессию.")
        sessions.discard(request.cookies.get(COOKIE))
        return logged_out(RedirectResponse("/login", status_code=303))

    async def page_response(request, page, *, error=None, status_code=200):
        query = {key: request.query_params.get(key, "")[:64] for key in ("q", "service", "secret", "limit", "result")}
        data = await run_in_threadpool(load_page, manager, page, query)
        action = ACTIONS.get((page, request.query_params.get("done")))
        return html(f"{page}.html", status_code=status_code, page=page, csrf=request.state.session.csrf,
                    notice=action[2] if action else None, error=error, **data)

    @app.get("/")
    async def dashboard(request: Request):
        return await page_response(request, "dashboard")

    @app.get("/{page}")
    async def section(request: Request, page: str):
        if page not in PAGES or page == "dashboard":
            raise HTTPException(404, "Страница не найдена.")
        return await page_response(request, page)

    @app.post("/{page}/{action}")
    async def apply_action(request: Request, page: str, action: str):
        if (page, action) not in ACTIONS:
            raise HTTPException(404, "Операция не найдена.")
        operation, required, _ = ACTIONS[page, action]
        fields = await authenticated_form(request)
        try:
            payload = form_payload(operation, fields, required)
            if operation == "unseal" and not unseal_attempts.admit():
                raise HTTPException(429, THROTTLED)
            await run_in_threadpool(manager.call, operation, **payload)
        except ManagerError as exc:
            code, message = MANAGER_ERRORS.get(exc.code, (503, "Manager не выполнил операцию."))
            return await page_response(request, page, error=message, status_code=code)
        except HTTPException as exc:
            return await page_response(request, page, error=exc.detail, status_code=exc.status_code)
        return RedirectResponse(f"{PAGES[page][0]}?done={action}", status_code=303)

    return app
