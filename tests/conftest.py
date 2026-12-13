"""Спільні фікстури: шлях до модулів і «чистий» стан MCP-сервера для кожного тесту."""
import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mcp_server  # noqa: E402

_SERVICES0 = copy.deepcopy(mcp_server.SERVICES)


@pytest.fixture(autouse=True)
def reset_server_state():
    mcp_server.SERVICES.clear()
    mcp_server.SERVICES.update(copy.deepcopy(_SERVICES0))
    mcp_server.ACTIONS.clear()
    yield
