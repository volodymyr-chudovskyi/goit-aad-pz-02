"""Тести MCP-сервера infra_monitor: бізнес-логіка tools і MCP-протокол."""
import json

import pytest
from mcp.shared.memory import create_connected_server_and_client_session

import mcp_server as srv


def test_check_service_known():
    data = json.loads(srv.check_service("api-gateway"))
    assert data["status"] == "degraded"
    assert data["p95_latency_ms"] > 5000
    assert data["replicas"] == 2


def test_check_service_unknown_and_invalid_name():
    assert "error" in json.loads(srv.check_service("payments"))
    # ін'єкція в назву сервісу відсікається регуляркою
    assert "invalid service name" in json.loads(srv.check_service("api; rm -rf /"))["error"]


def test_search_logs_window_and_level():
    errors = json.loads(srv.search_logs("api-gateway", "ERROR", 10))
    assert errors["count"] == 4
    assert all(e["level"] == "ERROR" and e["minutes_ago"] <= 10 for e in errors["entries"])
    everything = json.loads(srv.search_logs("api-gateway", "INFO", 10))
    assert everything["count"] == 9          # запис 25 хв тому не потрапляє у вікно
    assert everything["entries"][0]["minutes_ago"] == 1  # відсортовано від найновішого


@pytest.mark.parametrize("level,minutes", [("DEBUG", 10), ("ERROR", 0), ("ERROR", 500)])
def test_search_logs_rejects_bad_args(level, minutes):
    assert "error" in json.loads(srv.search_logs("api-gateway", level, minutes))


def test_scale_service_changes_replicas_and_validates_range():
    res = json.loads(srv.scale_service("api-gateway", 4))
    assert (res["from"], res["to"]) == (2, 4)
    assert srv.SERVICES["api-gateway"]["replicas"] == 4
    assert "error" in json.loads(srv.scale_service("api-gateway", 50))
    assert "error" in json.loads(srv.scale_service("api-gateway", 0))
    assert srv.ACTIONS == [{"action": "scale", "name": "api-gateway", "from": 2, "to": 4}]


def test_restart_service_resets_uptime():
    res = json.loads(srv.restart_service("auth-service"))
    assert res["action"] == "restarted"
    assert srv.SERVICES["auth-service"]["uptime_h"] == 0


@pytest.mark.anyio
async def test_mcp_protocol_lists_and_calls_tools():
    """Перевірка через справжній MCP ClientSession (in-memory транспорт)."""
    async with create_connected_server_and_client_session(srv.mcp._mcp_server) as client:
        tools = await client.list_tools()
        names = {t.name for t in tools.tools}
        assert names == {"check_service", "search_logs", "restart_service", "scale_service"}
        # у схемі scale_service є типізований аргумент replicas
        scale = next(t for t in tools.tools if t.name == "scale_service")
        assert scale.inputSchema["properties"]["replicas"]["type"] == "integer"
        res = await client.call_tool("check_service", {"name": "orders-db"})
        assert json.loads(res.content[0].text)["status"] == "healthy"


@pytest.fixture
def anyio_backend():
    return "asyncio"
