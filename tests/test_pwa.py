import base64
import json
import os
import re
import struct
from pathlib import Path

from todoapp import create_app
from tests.helpers import add_todo, register

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "todoapp" / "static"


def _png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert data[12:16] == b"IHDR"
    return struct.unpack(">II", data[16:24])


def test_manifest_is_installable_and_references_local_icons(client):
    response = client.get("/manifest.webmanifest")
    assert response.status_code == 200
    assert response.mimetype == "application/manifest+json"
    assert response.headers["Cache-Control"] == "no-cache"
    assert "Set-Cookie" not in response.headers

    manifest = json.loads(response.data)
    assert manifest["name"] == "todothing"
    assert manifest["short_name"] == "todothing"
    assert manifest["start_url"] == "/"
    assert manifest["scope"] == "/"
    assert manifest["display"] == "standalone"
    assert manifest["theme_color"] == "#0f766e"

    purposes = set()
    sizes = set()
    for icon in manifest["icons"]:
        assert icon["type"] == "image/png"
        assert icon["src"].startswith("/static/icons/")
        assert "://" not in icon["src"]
        icon_path = ROOT / "todoapp" / icon["src"].lstrip("/")
        assert icon_path.is_file(), icon["src"]
        assert f"{_png_size(icon_path)[0]}x{_png_size(icon_path)[1]}" == icon["sizes"]
        purposes.add(icon["purpose"])
        sizes.add(icon["sizes"])
    assert {"192x192", "512x512"} <= sizes
    assert {"any", "maskable"} <= purposes


def test_service_worker_is_root_scoped_and_not_cached(client):
    response = client.get("/sw.js")
    assert response.status_code == 200
    assert response.mimetype == "text/javascript"
    assert response.headers["Service-Worker-Allowed"] == "/"
    assert "no-cache" in response.headers["Cache-Control"]
    assert "Set-Cookie" not in response.headers
    assert response.data == (STATIC / "sw.js").read_bytes()

    source = response.get_data(as_text=True)
    assert 'request.mode === "navigate"' in source
    assert "fetch(request).catch" in source
    assert "cache.put" in source
    assert "OFFLINE_URL" in source
    assert "const CACHEABLE_PATHS = new Set(PRECACHE_URLS)" in source
    assert "return CACHEABLE_PATHS.has(url.pathname)" in source
    assert "if (!isPublicStaticAsset(url))" in source


def test_every_precached_asset_exists_and_is_public_static_only():
    source = (STATIC / "sw.js").read_text()
    block = re.search(r"PRECACHE_URLS = Object\.freeze\(\[(.*?)\]\);", source, re.S)
    assert block is not None
    raw_urls = block.group(1)
    urls = re.findall(r'"([^"]+)"', raw_urls)
    if "MANIFEST_URL" in raw_urls:
        urls.append("/manifest.webmanifest")
    if "OFFLINE_URL" in raw_urls:
        urls.append("/static/offline.html")

    assert "/manifest.webmanifest" in urls
    assert "/static/offline.html" in urls
    assert "/static/style.css" in urls
    assert "/static/pwa.js" in urls
    assert "/static/sw.js" not in urls

    for url in urls:
        assert url == "/manifest.webmanifest" or url.startswith("/static/")
        if url == "/manifest.webmanifest":
            path = STATIC / "manifest.webmanifest"
        else:
            path = STATIC / url.removeprefix("/static/")
        assert path.is_file(), url


def test_offline_page_is_static_generic_and_csp_compatible(client):
    response = client.get("/static/offline.html")
    assert response.status_code == 200
    assert "Set-Cookie" not in response.headers
    body = response.get_data(as_text=True)
    assert "You're offline" in body
    assert "Reconnect" in body
    assert "/static/style.css" in body
    assert "<script" not in body
    assert "<style" not in body
    assert re.search(r"<[^>]+\son[a-z]+\s*=", body) is None


def test_pages_include_pwa_metadata_and_registration(client):
    page = client.get("/register")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert '<link rel="manifest" href="/manifest.webmanifest">' in html
    assert '<meta name="theme-color" content="#0f766e">' in html
    assert '<link rel="apple-touch-icon"' in html
    assert 'src="/static/pwa.js"' in html
    csp = page.headers["Content-Security-Policy"]
    assert "worker-src 'self'" in csp
    assert "manifest-src 'self'" in csp
    assert "connect-src 'self'" in csp
    assert "script-src 'self'" in csp


def test_authenticated_and_api_responses_remain_no_store(client):
    register(client)
    add_todo(client, content_ciphertext="Y2lwaGVydGV4dA==")
    dashboard = client.get("/")
    assert dashboard.headers["Cache-Control"] == "no-store"
    assert "manifest.webmanifest" in dashboard.get_data(as_text=True)

    csrf = re.search(
        r'name="csrf-token" content="([^"]+)"', dashboard.get_data(as_text=True)
    ).group(1)
    configured = client.post(
        "/api/notes-vault",
        json={
            "salt": base64.b64encode(os.urandom(16)).decode(),
            "check_nonce": base64.b64encode(os.urandom(12)).decode(),
            "check_ciphertext": base64.b64encode(os.urandom(40)).decode(),
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert configured.status_code == 200
    api = client.get("/api/legacy-content")
    assert api.status_code == 200
    assert api.headers["Cache-Control"] == "no-store"
    assert api.get_json() == {"items": []}
    assert "manifest.webmanifest" not in api.get_data(as_text=True)
    account = client.get("/account")
    assert account.headers["Cache-Control"] == "no-store"
    assert "alice" in account.get_data(as_text=True)


def test_service_worker_and_manifest_do_not_create_anonymous_sessions(client):
    app = client.application
    for path in ("/manifest.webmanifest", "/sw.js", "/static/offline.html"):
        client.delete_cookie(app.config["SESSION_COOKIE_NAME"])
        response = client.get(path)
        assert response.status_code == 200
        assert "Set-Cookie" not in response.headers
        assert client.get_cookie(app.config["SESSION_COOKIE_NAME"]) is None


def test_manifest_route_does_not_depend_on_instance_data(tmp_path):
    database = tmp_path / "pwa.sqlite3"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(database),
            "ARGON2_TIME_COST": 1,
            "ARGON2_MEMORY_COST": 8192,
            "ARGON2_PARALLELISM": 1,
        }
    )
    client = app.test_client()
    assert client.get("/manifest.webmanifest").status_code == 200
    assert client.get("/sw.js").status_code == 200
    assert client.get("/static/offline.html").status_code == 200
