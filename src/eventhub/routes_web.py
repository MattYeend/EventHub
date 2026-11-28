"""Static administration page, served from the API's own origin.

Same origin plus bearer tokens held in memory means no CORS configuration is needed and no
cookies exist for a cross-site request to ride on, so CSRF does not apply.
"""

from __future__ import annotations

from importlib.resources import files

from fastapi import APIRouter, Response

ADMIN_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

router = APIRouter(prefix="/admin", include_in_schema=False)

# A fixed allow-list: the request path never selects a file name.
_ASSETS = {
    "page": ("admin.html", "text/html; charset=utf-8"),
    "script": ("admin.js", "text/javascript; charset=utf-8"),
    "style": ("admin.css", "text/css; charset=utf-8"),
}


def _serve(key: str) -> Response:
    filename, media_type = _ASSETS[key]
    body = files("eventhub").joinpath("web", filename).read_bytes()
    return Response(content=body, media_type=media_type)


@router.get("")
def admin_page() -> Response:
    return _serve("page")


@router.get("/app.js")
def admin_script() -> Response:
    return _serve("script")


@router.get("/app.css")
def admin_style() -> Response:
    return _serve("style")
