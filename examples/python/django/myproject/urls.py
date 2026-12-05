import os

from django.http import HttpResponse, JsonResponse
from django.urls import path, re_path
from oidc_exchange import OidcExchange

# `[server] base_path = "/auth"` in config.toml tells the service it is mounted at /auth.
oidc = OidcExchange(config=os.path.join(os.path.dirname(__file__), "..", "..", "config.toml"))


def index(request):
    return JsonResponse({"message": "Django app with oidc-exchange mounted at /auth"})


def request_headers(request):
    # WSGI gives Django one value per header name, with names in upper case.
    headers = [
        (key[5:].replace("_", "-").lower(), str(value))
        for key, value in request.META.items()
        if key.startswith("HTTP_")
    ]
    for key, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
        if request.META.get(key):
            headers.append((name, str(request.META[key])))
    return headers


def oidc_view(request, oidc_path=""):
    # Pass the path still percent-encoded when the server gives it (gunicorn sets RAW_URI),
    # otherwise the decoded path. Either way it includes /auth, which the service removes.
    raw_uri = request.META.get("RAW_URI") or request.META.get("REQUEST_URI")
    if isinstance(raw_uri, str):
        raw_path, path_is_raw = raw_uri.partition("?")[0].encode("latin-1"), True
    else:
        raw_path, path_is_raw = request.path.encode("utf-8"), False

    response = oidc.handle_request_sync(
        {
            "method": request.method,
            "raw_path": raw_path,
            "query": request.META.get("QUERY_STRING", "").encode("latin-1"),
            "headers": request_headers(request),
            "body": request.body,
            "path_is_raw": path_is_raw,
        }
    )

    django_response = HttpResponse(content=response["body"], status=response["status"])
    del django_response.headers["Content-Type"]
    # A Django response holds one value per header name. The service sends each name once,
    # but join repeated values, as HTTP allows for every header except Set-Cookie.
    seen = set()
    for name, value in response["headers"]:
        key = name.lower()
        if key in seen and key != "set-cookie":
            value = f"{django_response.headers[name]}, {value}"
        seen.add(key)
        django_response.headers[name] = value
    return django_response


urlpatterns = [
    path("", index),
    re_path(r"^auth/(?P<oidc_path>.*)$", oidc_view),
]
