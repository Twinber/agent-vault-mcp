"""Modular Starlette HTTP route builders for Agent Vault MCP."""

from .assets import build_asset_routes
from .auth_web import build_auth_web_routes, build_pair_route
from .deps import AppContext, build_app_context
from .health import build_health_routes
from .oauth import build_oauth_routes

__all__ = [
    "AppContext",
    "build_app_context",
    "build_asset_routes",
    "build_auth_web_routes",
    "build_health_routes",
    "build_oauth_routes",
    "build_pair_route",
]
