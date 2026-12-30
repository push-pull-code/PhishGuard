"""API access checks for loopback and authenticated deployments."""

from ipaddress import ip_address
from secrets import compare_digest

from fastapi import Request


def is_loopback(request: Request) -> bool:
    if request.client is None:
        return False
    try:
        return ip_address(request.client.host).is_loopback
    except ValueError:
        return False


def has_api_token(request: Request) -> bool:
    token = request.app.state.api_token
    if not token:
        return False
    authorization = request.headers.get("Authorization", "")
    return compare_digest(authorization.encode(), f"Bearer {token}".encode())
