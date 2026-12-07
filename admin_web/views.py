"""Load only administrative metadata and prepare it for the HTML views."""

from collections import Counter


AUDIT_SAMPLE = 100
RESULTS = {"allowed": "Разрешено", "denied": "Отказано", "error": "Ошибка"}

PAGES = {
    "dashboard": ("/", "Обзор", "dashboard"),
    "secrets": ("/secrets", "Секреты", "key"),
    "services": ("/services", "Сервисы", "services"),
    "policies": ("/policies", "Политики доступа", "shield"),
    "audit": ("/audit", "Журнал аудита", "list"),
    "vault": ("/vault", "Хранилище", "vault"),
}

STATUS_NAMES = {
    "UNINITIALIZED": "Не инициализировано", "SEALED": "Хранилище закрыто",
    "UNSEALED": "Хранилище открыто", "offline": "Manager недоступен",
}


def load_page(manager, page, query):
    status = manager.status()
    data = {"status": status, "query": query, "results": RESULTS, "audit_sample": AUDIT_SAMPLE}
    available = status != "offline"
    if page in {"dashboard", "secrets", "policies"}:
        secrets = manager.optional("secret.list") if status == "UNSEALED" else None
        data["secrets"] = secrets
        data["visible_secrets"] = None if secrets is None else [
            item for item in secrets if query.get("q", "").casefold() in item["name"].casefold()
        ]
    if page in {"dashboard", "services", "policies"}:
        data["services"] = manager.optional("service.list") if available else None
        policies = manager.optional("policy.list") if available else None
        data["policies"] = policies
        data["visible_policies"] = None if policies is None else [
            item for item in policies if query.get("service", "").casefold() in item["service_id"].casefold()
            and query.get("secret", "").casefold() in item["secret_name"].casefold()
        ]
        if page == "services" and policies is not None:
            data["rights"] = {item["service_id"]: [] for item in data["services"] or []}
            for item in policies:
                data["rights"].setdefault(item["service_id"], []).append(item["secret_name"])
    if page in {"dashboard", "audit"}:
        events = manager.optional("audit.list", limit=AUDIT_SAMPLE) if available else None
        data["events"] = events
        if page == "dashboard":
            data["counts"] = Counter(item["result"] for item in events) if events is not None else None
            data["visible_events"] = events[:6] if events is not None else None
        else:
            limit = query.get("limit", "25")
            limit = int(limit) if limit in {"10", "25", "50", "100"} else 25
            data["limit"] = limit
            data["visible_events"] = None if events is None else [
                item for item in events if (not query.get("result") or item["result"] == query["result"])
                and query.get("service", "").casefold() in item["service_id"].casefold()
            ][:limit]
    return data
