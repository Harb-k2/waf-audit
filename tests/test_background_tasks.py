import asyncio

from waf.core.background_tasks import (
    active_background_task_count,
    drain_background_tasks,
    schedule_background_task,
)


def test_background_task_is_tracked_and_drained():
    events: list[str] = []

    async def operation():
        await asyncio.sleep(0)
        events.append("completed")

    async def scenario():
        assert schedule_background_task(operation, task_name="test-background") is True
        await asyncio.sleep(0)
        await drain_background_tasks(timeout_seconds=1.0)

    asyncio.run(scenario())

    assert events == ["completed"]
    assert active_background_task_count() == 0


def test_background_task_failure_is_contained_and_logged(caplog):
    async def scenario():
        async def operation():
            raise RuntimeError("simulated integration outage")

        assert schedule_background_task(operation, task_name="chaos-background") is True
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        await drain_background_tasks(timeout_seconds=1.0)

    with caplog.at_level("ERROR"):
        asyncio.run(scenario())

    assert "background task failed" in caplog.text
    assert active_background_task_count() == 0


def test_background_task_pool_rejects_when_full(monkeypatch):
    import waf.core.background_tasks as background_tasks

    monkeypatch.setattr(background_tasks, "MAX_BACKGROUND_TASKS", 0)

    async def scenario():
        async def operation():
            return None

        return schedule_background_task(operation, task_name="dropped-background")

    assert asyncio.run(scenario()) is False
