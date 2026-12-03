import json
import logging
from collections.abc import Sequence
from itertools import batched

from aiohttp import ClientError, ClientResponseError
from aiohttp.web import HTTPBadGateway, HTTPForbidden
from neuro_admin_client import AdminClient
from neuro_admin_client import Permission as AdminPermission
from neuro_auth_client import Permission

logger = logging.getLogger(__name__)


def _listing_permission(permission: AdminPermission) -> AdminPermission:
    # The Auth tree can use an ancestor grant up to the first empty path segment.
    prefix, empty_segment, _ = permission.uri.path.partition("//")
    if empty_segment:
        return AdminPermission(permission.uri.with_path(prefix), permission.action)
    return permission


class AdminPermissions:
    def __init__(self, client: AdminClient) -> None:
        self._client = client

    async def get_missing(
        self,
        username: str,
        permissions: Sequence[Permission],
        *,
        for_listing: bool = False,
    ) -> set[Permission]:
        missing: set[Permission] = set()
        try:
            # Admin rejects raw delimiters, including empty queries and fragments.
            if any(
                "?" in permission.uri or "#" in permission.uri
                for permission in permissions
            ):
                raise ValueError(
                    "Permission URIs must not contain a query or fragment."
                )
            # Keep each batch below Admin's request size limit.
            for batch in batched(permissions, 100):
                requested = [
                    AdminPermission(permission.uri, permission.action)
                    for permission in batch
                ]
                if for_listing:
                    requested = [
                        _listing_permission(permission) for permission in requested
                    ]
                denied = set(
                    await self._client.get_missing_user_permissions(username, requested)
                )
                missing.update(
                    permission
                    for permission, candidate in zip(batch, requested, strict=True)
                    if candidate in denied
                )
        except (ClientError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            status = exc.status if isinstance(exc, ClientResponseError) else None
            logger.warning(
                "Admin could not evaluate permissions (%s, HTTP status %s)",
                type(exc).__name__,
                status,
            )
            raise HTTPBadGateway() from exc
        return missing

    async def check(self, username: str, permission: Permission) -> None:
        if await self.get_missing(username, [permission]):
            raise HTTPForbidden(
                text=json.dumps(
                    {"missing": [{"uri": permission.uri, "action": permission.action}]}
                ),
                content_type="application/json",
            )
