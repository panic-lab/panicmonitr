"""Focused tests for dashboard terminal ownership and relay routing."""

from __future__ import annotations

import concurrent.futures
import unittest
from unittest import mock

from src.webapp import ShellLeaseRegistry, _serve_browser_shell


class _Engine:
    node_id = "a" * 64


class _WebSocket:
    def __init__(self) -> None:
        self.closed: tuple[int | None, str | None] | None = None

    def close(self, reason=None, message=None) -> None:
        self.closed = (reason, message)


class ShellLeaseRegistryTests(unittest.TestCase):
    def test_one_owner_per_node_and_public_snapshot(self) -> None:
        registry = ShellLeaseRegistry(max_sessions=4)
        token, reason = registry.acquire("a" * 64, surface="tab", client_id="tab-a")

        self.assertIsNotNone(token)
        self.assertIsNone(reason)
        duplicate, duplicate_reason = registry.acquire(
            "a" * 64, surface="embedded", client_id="page-b"
        )
        self.assertIsNone(duplicate)
        self.assertEqual(duplicate_reason, "duplicate")
        stale, stale_reason = registry.acquire(
            "a" * 64, surface="tab", client_id="tab-a"
        )
        self.assertIsNone(stale)
        self.assertEqual(stale_reason, "stale-owner")

        registry.mark_connected("a" * 64, token)
        snapshot = registry.snapshot()
        self.assertEqual(snapshot[0]["node_id"], "a" * 64)
        self.assertEqual(snapshot[0]["surface"], "tab")
        self.assertEqual(snapshot[0]["state"], "connected")
        self.assertNotIn("token", snapshot[0])
        self.assertNotIn("client_id", snapshot[0])

    def test_capacity_and_token_safe_release(self) -> None:
        registry = ShellLeaseRegistry(max_sessions=2)
        first, _ = registry.acquire("a" * 64, surface="tab", client_id="a")
        second, _ = registry.acquire("b" * 64, surface="tab", client_id="b")
        third, reason = registry.acquire("c" * 64, surface="tab", client_id="c")

        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertIsNone(third)
        self.assertEqual(reason, "capacity")
        self.assertFalse(registry.release("a" * 64, "not-the-owner"))
        self.assertTrue(registry.release("a" * 64, first))
        replacement, reason = registry.acquire(
            "c" * 64, surface="embedded", client_id="c"
        )
        self.assertIsNotNone(replacement)
        self.assertIsNone(reason)

    def test_concurrent_acquire_has_exactly_one_winner(self) -> None:
        registry = ShellLeaseRegistry(max_sessions=4)

        def acquire(index: int):
            return registry.acquire(
                "d" * 64, surface="tab", client_id=f"tab-{index}"
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(acquire, range(8)))

        self.assertEqual(sum(token is not None for token, _ in results), 1)
        self.assertEqual(sum(reason == "duplicate" for _, reason in results), 7)


class BrowserShellRelayTests(unittest.TestCase):
    def test_local_relay_marks_connected_and_always_releases(self) -> None:
        registry = ShellLeaseRegistry(max_sessions=4)
        ws = _WebSocket()
        seen: list[dict[str, str]] = []

        def serve(_ws, _engine, on_connected):
            on_connected()
            seen.extend(registry.snapshot())

        with mock.patch("src.webapp._serve_local_shell", side_effect=serve):
            _serve_browser_shell(
                ws,
                _Engine(),
                registry,
                "a" * 64,
                surface="tab",
                client_id="tab-a",
            )

        self.assertEqual(seen[0]["state"], "connected")
        self.assertEqual(registry.snapshot(), [])

    def test_duplicate_and_capacity_have_actionable_close_codes(self) -> None:
        duplicate_registry = ShellLeaseRegistry(max_sessions=4)
        duplicate_registry.acquire("a" * 64, surface="tab", client_id="owner")
        duplicate_ws = _WebSocket()
        _serve_browser_shell(
            duplicate_ws,
            _Engine(),
            duplicate_registry,
            "a" * 64,
            surface="tab",
            client_id="other",
        )
        self.assertEqual(duplicate_ws.closed[0], 1008)
        self.assertIn("already open", duplicate_ws.closed[1])

        stale_ws = _WebSocket()
        _serve_browser_shell(
            stale_ws,
            _Engine(),
            duplicate_registry,
            "a" * 64,
            surface="tab",
            client_id="owner",
        )
        self.assertEqual(stale_ws.closed[0], 1012)
        self.assertIn("still closing", stale_ws.closed[1])

        capacity_registry = ShellLeaseRegistry(max_sessions=1)
        capacity_registry.acquire("b" * 64, surface="tab", client_id="owner")
        capacity_ws = _WebSocket()
        _serve_browser_shell(
            capacity_ws,
            _Engine(),
            capacity_registry,
            "a" * 64,
            surface="tab",
            client_id="other",
        )
        self.assertEqual(capacity_ws.closed[0], 1013)
        self.assertIn("capacity", capacity_ws.closed[1])


if __name__ == "__main__":
    unittest.main()
