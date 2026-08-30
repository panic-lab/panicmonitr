import io
import os
import stat
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import nacl.encoding
import nacl.signing

from src.controlsock import _ControlHandler
from src.identity import _atomic_write_bytes, _atomic_write_text
from src.log import OP_GENESIS, TrustLog
from src.notifier import WebhookNotifier
from src.webapp import WebApp, _HTML, _TERMINAL_CLIENT_JS, _TERMINAL_PAGE_HTML


class _ControlEngine:
    def __init__(self) -> None:
        self.removed: tuple[str, str] | None = None

    def remove_peer_tag(self, nid: str, tag: str):
        self.removed = (nid, tag)
        return None


class _FakeRole:
    value = "both"


_TEST_PASSWORD = "correct-horse-battery-staple"


class _FakeEngine:
    node_id = "a" * 64
    role = _FakeRole()
    stats_collector = None
    loop = None

    def get_own_stats(self):
        return None

    def get_device_states(self):
        return []

    def verify_identity_password(self, password):
        return password == _TEST_PASSWORD

    def dashboard_session_secret(self):
        # Stable (seed-derived in the real engine) so sessions survive restarts.
        return b"\x11" * 32

    @property
    def history(self):
        return None

    @property
    def logstore(self):
        return None


def node_id_for(key: nacl.signing.SigningKey) -> str:
    return key.verify_key.encode(encoder=nacl.encoding.HexEncoder).decode()


class MiscRegressionTests(unittest.TestCase):
    def test_controlsocket_delete_tag_uses_query_parser(self) -> None:
        engine = _ControlEngine()
        old_engine = getattr(_ControlHandler, "engine", None)
        _ControlHandler.engine = engine
        try:
            handler = _ControlHandler.__new__(_ControlHandler)
            handler.path = "/v1/peers/peer-a/tags?tag=foo&other=bar"
            handler._read_body = lambda: self.fail("_read_body should not be called")
            handler._reply = lambda err: setattr(handler, "reply_error", err)

            handler._route_peers("DELETE", ["peer-a", "tags"])

            self.assertEqual(engine.removed, ("peer-a", "foo"))
            self.assertIsNone(getattr(handler, "reply_error", None))
        finally:
            if old_engine is None:
                delattr(_ControlHandler, "engine")
            else:
                _ControlHandler.engine = old_engine

    def test_log_reload_does_not_clear_entries_before_parse(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            signing_key = nacl.signing.SigningKey.generate()
            own_node_id = node_id_for(signing_key)
            log = TrustLog(Path(d) / "log.jsonl", signing_key=signing_key, own_node_id=own_node_id)
            log.append(OP_GENESIS, {"node_id": own_node_id})
            self.assertEqual(len(log.entries()), 1)

            original = log._read_verified_entries

            def checked_read():
                self.assertEqual(len(log.entries()), 1)
                return original()

            log._read_verified_entries = checked_read  # type: ignore[method-assign]
            future = time.time() + 5
            os.utime(log._path, (future, future))

            self.assertTrue(log.reload_if_changed())
            self.assertEqual(len(log.entries()), 1)

    def test_identity_atomic_writes_create_restrictive_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "secret.key"
            real_replace = os.replace
            seen_modes: list[int] = []

            def checked_replace(src, dst):
                seen_modes.append(stat.S_IMODE(Path(src).stat().st_mode))
                real_replace(src, dst)

            with mock.patch("src.identity.os.replace", checked_replace):
                _atomic_write_bytes(path, b"secret", mode=0o600)
                _atomic_write_text(Path(d) / "meta.json", "{}", mode=0o600)

            self.assertEqual(seen_modes, [0o600, 0o600])
            self.assertEqual(path.read_bytes(), b"secret")

    def test_webhook_http_error_reads_available_body_safely(self) -> None:
        body = b"x" * 600
        err = urllib.error.HTTPError(
            "https://example.invalid",
            500,
            "server error",
            hdrs=None,
            fp=io.BytesIO(body),
        )

        with mock.patch("urllib.request.urlopen", side_effect=err):
            status_code, text = WebhookNotifier("https://example.invalid")._post(b"{}")

        self.assertEqual(status_code, 500)
        self.assertEqual(text, "x" * 512)

    def test_web_container_log_routes_reject_invalid_ids(self) -> None:
        app = WebApp(_FakeEngine(), port=0)
        class _Server:
            def serve_forever(self):
                return None

            def shutdown(self):
                return None

        with mock.patch("werkzeug.serving.make_server", return_value=_Server()):
            app.start()
        try:
            client = app._app.test_client()
            # The dashboard is login-gated; authenticate so we reach the route's
            # own id validation rather than the auth guard. The test client
            # persists the session cookie set by /login.
            client.post("/login", data={"password": _TEST_PASSWORD})
            local = client.get("/api/container/bad;id/logs")
            peer = client.get(f"/api/node/{'b' * 64}/container/bad;id/logs")
            self.assertEqual(local.status_code, 400)
            self.assertEqual(peer.status_code, 400)
            # And without a session, the guard rejects before the route.
            anon = app._app.test_client()
            self.assertEqual(anon.get("/api/container/bad;id/logs").status_code, 401)
        finally:
            app.stop()

    def test_web_js_uses_abort_controller_and_stale_response_guards(self) -> None:
        self.assertIn("new AbortController()", _HTML)
        self.assertIn("state.token !== token", _HTML)
        self.assertIn("getNodeId(d)", _HTML)

    def test_web_terminal_surfaces_share_client_and_cross_tab_contract(self) -> None:
        self.assertIn('id="term-open"', _HTML)
        self.assertIn('id="term-open-tab"', _HTML)
        self.assertIn("window.open('/terminal/'", _HTML)
        self.assertIn("panic-shell-", _HTML)
        self.assertIn("BroadcastChannel", _TERMINAL_CLIENT_JS)
        self.assertIn("surface: this.surface", _TERMINAL_CLIENT_JS)
        self.assertIn("requestFullscreen", _TERMINAL_PAGE_HTML)
        self.assertIn("new window.PanicTerminal", _TERMINAL_PAGE_HTML)


class _NullServer:
    def serve_forever(self):
        return None

    def shutdown(self):
        return None


class WebAuthTests(unittest.TestCase):
    """The :42069 control plane is gated by an identity-password login."""

    def _make_app(self) -> WebApp:
        app = WebApp(_FakeEngine(), port=42069)
        with mock.patch("werkzeug.serving.make_server", return_value=_NullServer()):
            app.start()
        return app

    def test_unauthed_page_redirects_to_login(self) -> None:
        app = self._make_app()
        try:
            r = app._app.test_client().get("/")
            self.assertEqual(r.status_code, 302)
            self.assertIn("/login", r.headers.get("Location", ""))
        finally:
            app.stop()

    def test_unauthed_api_returns_401(self) -> None:
        app = self._make_app()
        try:
            self.assertEqual(app._app.test_client().get("/api/dashboard").status_code, 401)
        finally:
            app.stop()

    def test_wrong_password_rejected_and_grants_no_session(self) -> None:
        app = self._make_app()
        try:
            client = app._app.test_client()
            r = client.post("/login", data={"password": "nope"})
            self.assertEqual(r.status_code, 401)
            # Still no session: the API stays locked.
            self.assertEqual(client.get("/api/dashboard").status_code, 401)
        finally:
            app.stop()

    def test_correct_password_opens_session(self) -> None:
        app = self._make_app()
        try:
            client = app._app.test_client()
            r = client.post("/login", data={"password": _TEST_PASSWORD})
            self.assertEqual(r.status_code, 302)
            self.assertEqual(client.get("/api/dashboard").status_code, 200)
            # Logout clears it again.
            client.get("/logout")
            self.assertEqual(client.get("/api/dashboard").status_code, 401)
        finally:
            app.stop()

    def test_terminal_page_is_authenticated_and_validates_known_nodes(self) -> None:
        app = self._make_app()
        try:
            anon = app._app.test_client()
            self.assertEqual(anon.get(f"/terminal/{'a' * 64}").status_code, 302)

            client = app._app.test_client()
            client.post("/login", data={"password": _TEST_PASSWORD})
            local = client.get(f"/terminal/{'a' * 64}")
            self.assertEqual(local.status_code, 200)
            self.assertIn(b"local node", local.data)
            self.assertIn(b"terminal-host", local.data)
            self.assertEqual(client.get("/terminal/not-a-node").status_code, 400)
            self.assertEqual(client.get(f"/terminal/{'b' * 64}").status_code, 404)
        finally:
            app.stop()

    def test_dashboard_reports_public_shell_session_state(self) -> None:
        app = self._make_app()
        try:
            token, _ = app._shell_leases.acquire(
                "a" * 64, surface="tab", client_id="private-client"
            )
            app._shell_leases.mark_connected("a" * 64, token)
            client = app._app.test_client()
            client.post("/login", data={"password": _TEST_PASSWORD})
            dashboard = client.get("/api/dashboard").get_json()
            sessions = dashboard["shell_sessions"]
            self.assertEqual(dashboard["shell_capacity"], 4)
            self.assertEqual(sessions[0]["surface"], "tab")
            self.assertEqual(sessions[0]["state"], "connected")
            self.assertNotIn("client_id", sessions[0])
            self.assertNotIn("token", sessions[0])
        finally:
            app.stop()

    def test_foreign_origin_blocked(self) -> None:
        app = self._make_app()
        try:
            client = app._app.test_client()
            client.post("/login", data={"password": _TEST_PASSWORD})
            r = client.get("/api/dashboard", headers={"Origin": "http://evil.example"})
            self.assertEqual(r.status_code, 403)
        finally:
            app.stop()

    def test_session_secret_is_stable_across_restarts(self) -> None:
        # Same engine (same seed) → same Flask secret_key, so an existing cookie
        # stays valid after a daemon restart. This is the headline UX win over
        # the old per-startup token.
        engine = _FakeEngine()
        a, b = WebApp(engine, port=42069), WebApp(engine, port=42069)
        with mock.patch("werkzeug.serving.make_server", return_value=_NullServer()):
            a.start()
            b.start()
        try:
            self.assertEqual(a._app.secret_key, b._app.secret_key)
        finally:
            a.stop()
            b.stop()
