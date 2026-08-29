from __future__ import annotations

import asyncio

import pytest

from src.engine import MonitorEngine


def test_iroh_startup_retries_transient_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = MonitorEngine.__new__(MonitorEngine)
    attempts = 0
    delays: list[int] = []

    async def build() -> None:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise RuntimeError("network not ready")

    async def sleep(delay: int) -> None:
        delays.append(delay)

    monkeypatch.setattr(engine, "_build_iroh_node", build)
    monkeypatch.setattr(asyncio, "sleep", sleep)

    asyncio.run(engine._build_iroh_node_for_startup())

    assert attempts == 3
    assert delays == [1, 2]


def test_iroh_startup_stops_after_bounded_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = MonitorEngine.__new__(MonitorEngine)
    attempts = 0

    async def build() -> None:
        nonlocal attempts
        attempts += 1
        raise RuntimeError("offline")

    async def sleep(_delay: int) -> None:
        return None

    monkeypatch.setattr(engine, "_build_iroh_node", build)
    monkeypatch.setattr(asyncio, "sleep", sleep)

    with pytest.raises(RuntimeError, match="offline"):
        asyncio.run(engine._build_iroh_node_for_startup())

    assert attempts == 3
