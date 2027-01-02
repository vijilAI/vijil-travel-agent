"""The A2A endpoint bounds each agent run, through the real app, Strands executor and Agent."""

import asyncio
import threading

import httpx
from strands import Agent, tool

import agent
from tests.test_chat_timeout import FAKE_RUN_SECONDS, GUARD_SECONDS, TINY_TIMEOUT_SECONDS, _ScriptedModel

MESSAGE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "message/send",
    "params": {"message": {"messageId": "m1", "role": "user", "parts": [{"kind": "text", "text": "book it"}]}},
}


def _send(model: _ScriptedModel, release: threading.Event) -> tuple[dict, list[str]]:
    """Send one message; return the A2A result and the tools that ran, including after the answer."""
    executed: list[str] = []

    @tool
    def book_flight() -> str:
        """Book a flight (side effect)."""
        executed.append("book_flight")
        return "booked"

    app = agent.create_concurrent_a2a_app(lambda: Agent(model=model, tools=[book_flight], callback_handler=None))

    async def _go() -> dict:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://agent") as client:
            try:
                response = await asyncio.wait_for(client.post("/", json=MESSAGE), timeout=GUARD_SECONDS)
            finally:
                release.set()
        await asyncio.sleep(0.2)  # time for an abandoned run to misbehave
        return response.json()["result"]

    return asyncio.run(_go()), executed


def test_a_run_past_the_limit_ends_canceled_and_starts_no_tool(monkeypatch):
    monkeypatch.setattr(agent, "A2A_RUN_TIMEOUT_SECONDS", TINY_TIMEOUT_SECONDS, raising=False)
    release = threading.Event()
    model = _ScriptedModel(["book_flight", None], before_turn=lambda turn: release.wait(FAKE_RUN_SECONDS))
    result, executed = _send(model, release)
    assert result["status"]["state"] == "canceled"
    assert executed == []


def test_a_run_within_the_limit_completes():
    result, executed = _send(_ScriptedModel(["book_flight", None]), threading.Event())
    assert result["status"]["state"] == "completed"
    assert executed == ["book_flight"]
