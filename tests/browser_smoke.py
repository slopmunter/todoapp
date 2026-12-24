import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

import websocket
from werkzeug.serving import WSGIRequestHandler, make_server

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from todoapp import create_app
from todoapp.crypto import KdfParams, decrypt_todo, derive_keys, encrypt_todo
from todoapp.totp import totp


class QuietRequestHandler(WSGIRequestHandler):
    def log(self, _type, _message, *_args):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CDP:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=20, suppress_origin=True)
        self.next_id = 1
        self.events = []

    def send(self, method, params=None):
        request_id = self.next_id
        self.next_id += 1
        self.ws.send(json.dumps({"id": request_id, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == request_id:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)

    def evaluate(self, expression, await_promise=False):
        result = self.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": await_promise,
                "returnByValue": True,
            },
        )
        if result.get("exceptionDetails"):
            details = result["exceptionDetails"]
            text = details.get("exception", {}).get("description") or details.get("text")
            raise RuntimeError(f"JS error: {text}")
        return result.get("result", {}).get("value")

    def close(self):
        try:
            self.ws.close()
        except Exception:
            pass


def wait_js(cdp, expression, timeout=25, label=None):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            if cdp.evaluate(f"Boolean(({expression}))"):
                return
        except Exception as exc:
            last_error = exc
        time.sleep(0.15)
    raise TimeoutError(f"timed out waiting for {label or expression}: {last_error}")


def wait_async_js(cdp, expression, timeout=25, label=None):
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            if cdp.evaluate(expression, await_promise=True):
                return
        except Exception as exc:
            last_error = exc
        time.sleep(0.15)
    raise TimeoutError(f"timed out waiting for {label or expression}: {last_error}")


def main():
    if shutil.which("chromium") is None:
        raise SystemExit("Chromium is required for the browser smoke test.")

    db_dir = tempfile.mkdtemp(prefix="todothing-browser-db-")
    app = create_app(
        {
            "TESTING": False,
            "DATABASE": os.path.join(db_dir, "browser.sqlite3"),
            "COOKIE_SECURE": False,
            "ARGON2_TIME_COST": 1,
            "ARGON2_MEMORY_COST": 8192,
            "ARGON2_PARALLELISM": 1,
            "SESSION_HOURS": 1,
        }
    )
    server = make_server(
        "127.0.0.1",
        0,
        app,
        threaded=True,
        request_handler=QuietRequestHandler,
    )
    port = server.server_port
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    def stop_server():
        nonlocal server, server_thread
        if server is not None and server_thread.is_alive():
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=5)
        server = None

    def start_server():
        nonlocal server, server_thread
        server = make_server(
            "127.0.0.1",
            port,
            app,
            threaded=True,
            request_handler=QuietRequestHandler,
        )
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

    chrome_port = free_port()
    profile = tempfile.mkdtemp(prefix="todothing-chrome-")
    chrome = subprocess.Popen(
        [
            "chromium",
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--remote-debugging-port={chrome_port}",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    cdp = None
    try:
        deadline = time.time() + 15
        version = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{chrome_port}/json/version", timeout=1
                ) as response:
                    version = json.load(response)
                break
            except Exception:
                time.sleep(0.2)
        if version is None:
            raise RuntimeError("Chromium did not start")
        targets = json.load(
            urllib.request.urlopen(f"http://127.0.0.1:{chrome_port}/json/list")
        )
        page_target = next(t for t in targets if t["type"] == "page")
        cdp = CDP(page_target["webSocketDebuggerUrl"])
        cdp.send("Page.enable")
        cdp.send("Runtime.enable")
        cdp.send("WebAuthn.enable")
        cdp.send(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )
        cdp.send("Page.navigate", {"url": f"http://localhost:{port}/register"})
        wait_js(cdp, "document.readyState === 'complete' && !!document.querySelector('input[name=username]')")
        print("navigated:", cdp.evaluate("document.title"))

        # Register.
        cdp.evaluate(
            """
            (() => {
              const form = document.querySelector('form[action="/register"]');
              form.querySelector('input[name=username]').value = 'browseruser';
              form.querySelector('input[name=password]').value = 'correct horse battery staple';
              form.querySelector('input[name=confirm]').value = 'correct horse battery staple';
              form.requestSubmit();
              return true;
            })()
            """
        )
        wait_js(cdp, "location.pathname === '/' && !!document.querySelector('#notes-vault')")
        print("registered:", cdp.evaluate("document.querySelector('.username').textContent"))
        assert cdp.evaluate("!document.querySelector('#vault-new-passphrase').name")
        assert cdp.evaluate("!document.querySelector('.note-editor').name")

        # Create private vault.
        vault_pass = "a separate long vault passphrase"
        cdp.evaluate(
            f"""
            (() => {{
              document.querySelector('#vault-new-passphrase').value = {json.dumps(vault_pass)};
              document.querySelector('#vault-confirm-passphrase').value = {json.dumps(vault_pass)};
              document.querySelector('#vault-create-form').requestSubmit();
              return true;
            }})()
            """
        )
        wait_js(cdp, "document.querySelector('#vault-state').textContent === 'Unlocked'", timeout=30)
        wait_js(cdp, "!document.querySelector('#create-todo-form .title-editor').disabled", timeout=20)
        print("vault:", cdp.evaluate("document.querySelector('#vault-state').textContent"))

        # Add a todo with a title and a note, both encrypted in the browser.
        note = "browser-only secret note 🔒 café"
        title = '<img src=x onerror="window.__xss=1"> Browser todo'
        cdp.evaluate(
            f"""
            (() => {{
              const form = document.querySelector('#create-todo-form');
              form.querySelector('.title-editor').value = {json.dumps(title)};
              form.querySelector('.note-editor').value = {json.dumps(note)};
              form.requestSubmit();
              return true;
            }})()
            """
        )
        wait_js(
            cdp,
            f"location.pathname === '/' && [...document.querySelectorAll('.title-display')].some(e => e.textContent.includes({json.dumps(title)})) && [...document.querySelectorAll('.note-display')].some(e => e.textContent.includes('browser-only secret note'))",
            timeout=30,
        )
        assert cdp.evaluate("document.querySelector('.title-display img') === null")
        assert cdp.evaluate("window.__xss === undefined")
        print(
            "content rendered:",
            cdp.evaluate("[...document.querySelectorAll('.title-display')].map(e => e.textContent).join('|')"),
        )

        # Lock, then unlock with a wrong and then the right passphrase.
        cdp.evaluate("document.querySelector('#vault-lock').click(); true")
        wait_js(cdp, "document.querySelector('#vault-state').textContent === 'Locked' && !!document.querySelector('#vault-unlock-form:not([hidden])')", timeout=15)
        cdp.evaluate(
            """
            (() => {
              document.querySelector('#vault-passphrase').value = 'wrong passphrase';
              document.querySelector('#vault-unlock-form').requestSubmit();
              return true;
            })()
            """
        )
        wait_js(cdp, "document.querySelector('#vault-status').textContent.includes('Wrong vault passphrase')", timeout=20)
        print("wrong passphrase rejected")
        cdp.evaluate(
            f"""
            (() => {{
              document.querySelector('#vault-passphrase').value = {json.dumps(vault_pass)};
              document.querySelector('#vault-unlock-form').requestSubmit();
              return true;
            }})()
            """
        )
        wait_js(cdp, "document.querySelector('#vault-state').textContent === 'Unlocked'", timeout=30)
        wait_js(
            cdp,
            f"[...document.querySelectorAll('.title-display')].some(e => e.textContent.includes({json.dumps(title)})) && [...document.querySelectorAll('.note-display')].some(e => e.textContent.includes('browser-only secret note'))",
            timeout=20,
        )
        print("unlocked and decrypted again")

        # Add a todo, then plant old-style server-encrypted title and note in
        # it and let the browser migrate both into the private vault.
        cdp.evaluate(
            """
            (() => {
              const form = document.querySelector('#create-todo-form');
              form.querySelector('.title-editor').value = 'Temporary E2EE todo';
              form.querySelector('.note-editor').value = '';
              form.requestSubmit();
              return true;
            })()
            """
        )
        wait_js(
            cdp,
            "[...document.querySelectorAll('.title-display')].some(e => e.textContent.includes('Temporary E2EE todo'))",
            timeout=20,
        )

        legacy_title = "Legacy browser title"
        legacy_note = "legacy browser note"
        with sqlite3.connect(app.config["DATABASE"]) as conn:
            conn.row_factory = sqlite3.Row
            user = conn.execute("SELECT * FROM users").fetchone()
            todo = conn.execute(
                "SELECT * FROM todos ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            params = KdfParams(
                time_cost=user["kdf_time_cost"],
                memory_cost=user["kdf_memory_cost"],
                parallelism=user["kdf_parallelism"],
                version=user["kdf_version"],
            )
            _verifier, login_key = derive_keys(
                "correct horse battery staple", user["salt"], params
            )
            payload = decrypt_todo(
                login_key,
                user["id"],
                todo["id"],
                todo["nonce"],
                todo["ciphertext"],
            )
            payload["title"] = legacy_title
            payload["notes"] = legacy_note
            legacy_nonce, legacy_ciphertext = encrypt_todo(
                login_key, user["id"], todo["id"], payload
            )
            conn.execute(
                """
                UPDATE todos
                SET nonce = ?, ciphertext = ?, content_nonce = NULL,
                    content_ciphertext = NULL, notes_nonce = NULL,
                    notes_ciphertext = NULL
                WHERE id = ?
                """,
                (legacy_nonce, legacy_ciphertext, todo["id"]),
            )
            conn.commit()
            legacy_id = todo["id"]

        cdp.send("Page.reload")
        wait_js(
            cdp,
            f"[...document.querySelectorAll('.title-display')].some(e => e.textContent.includes({json.dumps(legacy_title)})) && [...document.querySelectorAll('.note-display')].some(e => e.textContent.includes({json.dumps(legacy_note)}))",
            timeout=40,
            label="legacy content migration",
        )
        print("legacy title and note migrated in browser")

        # Confirm SQLite holds only ciphertext and the server-side payload no
        # longer contains the title or note.
        with sqlite3.connect(app.config["DATABASE"]) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM todos").fetchall()
        assert len(rows) == 2
        for row in rows:
            assert row["content_ciphertext"]
            assert row["notes_ciphertext"] is None
            payload = decrypt_todo(
                login_key,
                user["id"],
                row["id"],
                row["nonce"],
                row["ciphertext"],
            )
            assert "title" not in payload
            assert "notes" not in payload
            for plaintext in (title, note, legacy_title, legacy_note):
                assert plaintext.encode() not in row["content_ciphertext"]
        raw_database = b""
        for suffix in ("", "-wal", "-shm"):
            database_path = app.config["DATABASE"] + suffix
            if os.path.exists(database_path):
                with open(database_path, "rb") as database_file:
                    raw_database += database_file.read()
        for plaintext in (title, note, legacy_title, legacy_note):
            assert plaintext.encode() not in raw_database
        print("database ciphertext verified, encrypted todo rows:", len(rows))

        # Enroll TOTP in the UI, then log out and complete a TOTP challenge.
        cdp.evaluate("document.querySelector('.username').click(); true")
        wait_js(cdp, "location.pathname === '/account' && document.readyState === 'complete'", timeout=15)
        cdp.evaluate(
            "document.querySelector('form[action=\"/account/totp/setup\"]').requestSubmit(); true"
        )
        wait_js(cdp, "!!document.querySelector('#totp-secret')", timeout=15)
        totp_secret = cdp.evaluate(
            "document.querySelector('#totp-secret').dataset.secret"
        )
        cdp.evaluate(
            f"""
            (() => {{
              const form = document.querySelector('form[action="/account/totp/enable"]');
              form.querySelector('input[name=code]').value = {json.dumps(totp(totp_secret))};
              form.requestSubmit();
              return true;
            }})()
            """
        )
        wait_js(
            cdp,
            "document.querySelectorAll('.recovery-code').length === 10",
            timeout=20,
        )
        recovery_codes = cdp.evaluate(
            "[...document.querySelectorAll('.recovery-code')].map(e => e.textContent)"
        )
        assert len(recovery_codes) == 10
        print("TOTP enabled, recovery codes shown")

        cdp.evaluate(
            "document.querySelector('form[action=\"/logout\"]').requestSubmit(); true"
        )
        wait_js(cdp, "location.pathname === '/login'", timeout=15)
        cdp.evaluate(
            """
            (() => {
              const form = document.querySelector('form[action="/login"]');
              form.querySelector('input[name=username]').value = 'browseruser';
              form.querySelector('input[name=password]').value = 'correct horse battery staple';
              form.requestSubmit();
              return true;
            })()
            """
        )
        wait_js(cdp, "location.pathname === '/login/verify' && document.readyState === 'complete'", timeout=15)
        cdp.evaluate(
            f"""
            (() => {{
              const form = document.querySelector('form[action="/login/verify"]');
              form.querySelector('input[name=code]').value = {json.dumps(totp(totp_secret))};
              form.requestSubmit();
              return true;
            }})()
            """
        )
        wait_js(cdp, "location.pathname === '/' && document.body.textContent.includes('Your todos')", timeout=20)
        print("TOTP login challenge completed")

        # Register a passkey, then use it as the second factor instead of TOTP.
        cdp.evaluate("document.querySelector('.username').click(); true")
        wait_js(cdp, "location.pathname === '/account' && document.readyState === 'complete'", timeout=15)
        cdp.evaluate(
            """
            (() => {
              document.querySelector('#passkey-name').value = 'Headless passkey';
              document.querySelector('#add-passkey').click();
              return true;
            })()
            """
        )
        wait_js(
            cdp,
            "[...document.querySelectorAll('.passkey-list strong')].some(e => e.textContent.includes('Headless passkey'))",
            timeout=30,
        )
        print("passkey registered")

        cdp.evaluate(
            "document.querySelector('form[action=\"/logout\"]').requestSubmit(); true"
        )
        wait_js(cdp, "location.pathname === '/login'", timeout=15)
        cdp.evaluate(
            """
            (() => {
              const form = document.querySelector('form[action="/login"]');
              form.querySelector('input[name=username]').value = 'browseruser';
              form.querySelector('input[name=password]').value = 'correct horse battery staple';
              form.requestSubmit();
              return true;
            })()
            """
        )
        wait_js(cdp, "location.pathname === '/login/verify' && document.readyState === 'complete'", timeout=15)
        cdp.evaluate("document.querySelector('#use-passkey').click(); true")
        wait_js(
            cdp,
            "location.pathname === '/' && document.body.textContent.includes('Your todos')",
            timeout=30,
        )
        print("passkey login completed")

        # Progressive Web App: installable manifest, root-scoped service worker,
        # public-only cache, and a generic offline fallback.
        manifest_info = cdp.send("Page.getAppManifest")
        assert manifest_info.get("errors") == [], manifest_info.get("errors")
        manifest = json.loads(manifest_info["data"])
        assert manifest["display"] == "standalone"
        assert manifest["start_url"] == "/"
        assert manifest["scope"] == "/"
        installability = cdp.send("Page.getInstallabilityErrors")
        assert installability.get("installabilityErrors") == [], installability
        print("PWA manifest installable:", manifest["name"])

        wait_async_js(
            cdp,
            "navigator.serviceWorker.ready.then(() => Boolean(navigator.serviceWorker.controller))",
            timeout=20,
            label="service worker controlling the page",
        )
        print("service worker active and controlling")

        cache_info = cdp.evaluate(
            """
            (async () => {
              const names = await caches.keys();
              const entries = {};
              for (const name of names) {
                const cache = await caches.open(name);
                entries[name] = (await cache.keys()).map(
                  (request) => new URL(request.url).pathname,
                );
              }
              return { names, entries };
            })()
            """,
            await_promise=True,
        )
        assert cache_info["names"], cache_info
        assert all(
            name.startswith("todothing-static-") for name in cache_info["names"]
        ), cache_info["names"]
        cached_paths = []
        for name in cache_info["names"]:
            cached_paths.extend(cache_info["entries"][name])
        assert "/static/offline.html" in cached_paths
        assert "/static/style.css" in cached_paths
        assert "/manifest.webmanifest" in cached_paths
        for path in cached_paths:
            assert (
                path == "/manifest.webmanifest" or path.startswith("/static/")
            ), path
            assert not path.startswith("/api/"), path
            assert path not in {"/", "/login", "/account", "/register"}, path

        csrf_value = cdp.evaluate(
            "document.querySelector('meta[name=csrf-token]').content"
        )
        sensitive = [
            title.encode(),
            note.encode(),
            legacy_title.encode(),
            legacy_note.encode(),
            b"browseruser",
            csrf_value.encode(),
        ]
        cached_contents = cdp.evaluate(
            """
            (async () => {
              const out = [];
              for (const name of await caches.keys()) {
                const cache = await caches.open(name);
                for (const request of await cache.keys()) {
                  const response = await cache.match(request);
                  out.push(await response.text());
                }
              }
              return out;
            })()
            """,
            await_promise=True,
        )
        for body in cached_contents:
            encoded = body.encode()
            for marker in sensitive:
                assert marker not in encoded, marker
        print("cache contains only public static assets:", len(cached_paths))

        # Take the server down to simulate a real network outage; headless
        # Chromium's offline emulation does not reliably propagate into
        # service-worker fetches.
        stop_server()
        cdp.send("Page.navigate", {"url": f"http://localhost:{port}/"})
        wait_js(
            cdp,
            "document.body && document.body.textContent.includes(\"You're offline\") && !!document.querySelector('.offline-card')",
            timeout=20,
            label="offline fallback page",
        )
        assert "Your todos" not in cdp.evaluate("document.body.textContent")
        print("offline navigation shows the generic offline page")

        api_offline = cdp.evaluate(
            "fetch('/api/legacy-content').then((response) => 'http:' + response.status).catch(() => 'network-error')",
            await_promise=True,
        )
        assert api_offline == "network-error", api_offline
        print("API requests are not served from cache while offline")

        start_server()
        cdp.send("Page.navigate", {"url": f"http://localhost:{port}/"})
        wait_js(
            cdp,
            "location.pathname === '/' && document.body.textContent.includes('Your todos')",
            timeout=25,
            label="online navigation after offline test",
        )
        print("online navigation recovered")
    finally:
        if cdp is not None:
            cdp.close()
        chrome.terminate()
        try:
            chrome.wait(timeout=5)
        except subprocess.TimeoutExpired:
            chrome.kill()
        if server is not None and server_thread.is_alive():
            server.shutdown()
            server.server_close()
        shutil.rmtree(db_dir, ignore_errors=True)
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    main()
