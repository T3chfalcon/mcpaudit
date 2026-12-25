"""The API serves the built dashboard from the same origin, under its own CSP."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from mcpaudit.api.app import create_app
from mcpaudit.api.config import ApiConfig
from mcpaudit.persistence import ScanStore


def client_for(tmp_path: Path, ui_dir: Path | None, token: str | None = None) -> TestClient:
    config = ApiConfig(
        db_path=tmp_path / "x.db",
        osv_dir=tmp_path / "osv",
        token=token,
        allowed_hosts=("127.0.0.1", "localhost", "testserver"),
        ui_dir=ui_dir,
    )
    return TestClient(create_app(config, store=ScanStore(None)), base_url="http://testserver")


def built_ui(tmp_path: Path) -> Path:
    ui = tmp_path / "webui"
    (ui / "assets").mkdir(parents=True)
    (ui / "index.html").write_text(
        '<!doctype html><script type="module" src="/assets/app.js"></script>'
    )
    (ui / "assets" / "app.js").write_text("console.log('ok')")
    secret = tmp_path / "secret.txt"
    secret.write_text("outside the dashboard")
    (ui / "assets" / "leak.txt").symlink_to(secret)
    return ui


def test_dashboard_served_with_ui_csp(tmp_path: Path) -> None:
    with client_for(tmp_path, built_ui(tmp_path)) as c:
        r = c.get("/")
        assert r.status_code == 200 and "<!doctype html>" in r.text
        csp = r.headers["content-security-policy"]
        assert (
            "script-src 'self'" in csp
            and "'unsafe-inline'" not in csp
            and "frame-ancestors 'none'" in csp
        )
        js = c.get("/assets/app.js")
        assert js.status_code == 200 and "javascript" in js.headers["content-type"]
        assert js.headers["x-content-type-options"] == "nosniff"
        api = c.get("/api/v1/health")
        assert api.headers["content-security-policy"].startswith("default-src 'none'")


def test_with_a_token_the_dashboard_loads_but_the_api_stays_locked(tmp_path: Path) -> None:
    # Regression (Phase 8 container smoke test): the page must load so it can ask for the token.
    token = "t" * 32
    with client_for(tmp_path, built_ui(tmp_path), token=token) as c:
        assert c.get("/").status_code == 200
        assert c.get("/assets/app.js").status_code == 200
        assert c.get("/api/v1/health").status_code == 200
        for path in (
            "/api/v1/rules",
            "/api/v1/openapi.json",
            "/API/v1/rules",
            "/api",
            "/api/v1/nonexistent",
        ):
            assert c.get(path).status_code == 401, path
        ok = c.get("/api/v1/rules", headers={"Authorization": f"Bearer {token}"})
        assert ok.status_code == 200


def test_token_check_covers_every_spelling_of_an_api_path() -> None:
    from mcpaudit.api.security import needs_token

    for path in ("/api/v1/rules", "//api/v1/rules", "///API/v1/x", "/Api", "/api/v1/openapi.json"):
        assert needs_token(path), path
    for path in ("/", "/index.html", "/assets/app.js", "/api/v1/health"):
        assert not needs_token(path), path


def test_dashboard_static_files_are_confined(tmp_path: Path) -> None:
    with client_for(tmp_path, built_ui(tmp_path)) as c:
        for path in (
            "/assets/../../secret.txt",
            "/%2e%2e/secret.txt",
            "/assets/%2e%2e/%2e%2e/secret.txt",
            "/assets/leak.txt",
        ):
            r = c.get(path)
            assert r.status_code == 404 or "outside the dashboard" not in r.text, path
        assert c.get("/missing.js").status_code == 404


def test_unknown_api_paths_are_json_404_not_the_dashboard(tmp_path: Path) -> None:
    with client_for(tmp_path, built_ui(tmp_path)) as c:
        r = c.get("/api/v1/nope")
        assert r.status_code == 404 and r.headers["content-type"].startswith("application/json")
        assert c.post("/api/v2/x", headers={"X-MCPAudit-Request": "1"}).status_code == 404


def test_dashboard_not_built_message(tmp_path: Path) -> None:
    with client_for(tmp_path, tmp_path / "empty") as c:
        r = c.get("/")
        assert r.status_code == 200 and "has not been built" in r.text
        assert "script-src 'self'" in r.headers["content-security-policy"]


def test_dashboard_respects_host_allow_list(tmp_path: Path) -> None:
    with client_for(tmp_path, built_ui(tmp_path)) as c:
        assert c.get("/", headers={"Host": "attacker.example"}).status_code == 400
