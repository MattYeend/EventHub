import re
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "src" / "eventhub" / "web"


def test_admin_page_is_served_without_authentication(client):
    response = client.get("/admin")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "EventHub administration" in response.text


def test_admin_assets_are_served_with_correct_types(client):
    script = client.get("/admin/app.js")
    style = client.get("/admin/app.css")
    assert script.status_code == 200 and "javascript" in script.headers["content-type"]
    assert style.status_code == 200 and style.headers["content-type"].startswith("text/css")


def test_unknown_admin_paths_are_not_found(client):
    assert client.get("/admin/other.txt").status_code == 404
    assert client.get("/admin/../pyproject.toml").status_code in {404, 422}


def test_strict_csp_applies_to_the_admin_page_only(client):
    policy = client.get("/admin").headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "Content-Security-Policy" not in client.get("/health").headers


def test_frames_are_denied_everywhere(client):
    assert client.get("/health").headers["X-Frame-Options"] == "DENY"
    assert client.get("/admin").headers["X-Frame-Options"] == "DENY"


def test_page_has_no_inline_script_or_style():
    html = (WEB / "admin.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)
    assert "<style" not in html
    assert " style=" not in html
    assert not re.search(r"\son[a-z]+=", html)  # no inline event handlers


def test_script_never_writes_markup_or_uses_storage():
    script = (WEB / "admin.js").read_text(encoding="utf-8")
    for banned in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "localStorage",
        "sessionStorage",
        "document.cookie",
    ):
        assert banned not in script, banned


def test_script_sends_no_credentials_automatically():
    script = (WEB / "admin.js").read_text(encoding="utf-8")
    assert 'credentials: "omit"' in script
