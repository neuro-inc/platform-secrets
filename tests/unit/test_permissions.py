from dataclasses import dataclass, field
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient as HttpClient
from jose import jwt
from pytest_aiohttp.plugin import AiohttpClient, AiohttpServer

from platform_secrets import api
from platform_secrets.config import Config, KubeConfig, PlatformAuthConfig, ServerConfig
from platform_secrets.service import Secret, Service

ENDPOINT = "/api/v1/secrets"
PROJECT = {"org_name": "org", "project_name": "project"}
PROJECT_URI = "secret://cluster/org/project"
SECRET = Secret(key="shared", value="dGVzdA==", **PROJECT)
USER_TOKEN = jwt.encode({"identity": "alice"}, "test-signing-key", algorithm="HS256")
USER_HEADERS = {"Authorization": f"Bearer {USER_TOKEN}"}
SERVICE_TOKEN = "test-service-token"


@dataclass
class Backend:
    admin_calls: list[list[dict[str, str]]] = field(default_factory=list)
    auth_calls: list[str] = field(default_factory=list)
    readable_uris: set[str] = field(default_factory=lambda: {f"{PROJECT_URI}/shared"})
    allow_write: bool = False
    fail_admin: bool = False

    async def verify_user(self, request: web.Request) -> web.Response:
        self.auth_calls.append("verify")
        if request.headers.get("Authorization") != USER_HEADERS["Authorization"]:
            raise web.HTTPUnauthorized()
        return web.json_response({"name": "alice"})

    async def get_tree(self, request: web.Request) -> web.Response:
        self.auth_calls.append("tree")
        assert request.query["uri"] == "secret://cluster"
        return web.json_response({"path": "/cluster", "action": "read", "children": {}})

    async def check(self, request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == f"Bearer {SERVICE_TOKEN}"
        permissions: list[dict[str, str]] = await request.json()
        self.admin_calls.append(permissions)
        if self.fail_admin:
            return web.Response(status=403, text="Private upstream diagnostic")
        allowed = [{"uri": uri, "action": "read"} for uri in self.readable_uris]
        if self.allow_write:
            allowed.append({"uri": PROJECT_URI, "action": "write"})
        missing = [
            permission for permission in permissions if permission not in allowed
        ]
        return web.json_response(
            {"missing": missing},
            status=403 if missing else 200,
            headers={"X-Apolo-Permissions-Evaluated": "true"},
        )


@pytest.fixture
def backend() -> Backend:
    return Backend()


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    storage = AsyncMock(spec=Service)
    storage.get_secret.return_value = SECRET
    storage.get_all_secrets.return_value = [SECRET]
    monkeypatch.setattr(api, "Service", MagicMock(return_value=storage))
    monkeypatch.setattr(api, "KubeClientSelector", MagicMock())
    return storage


@pytest.fixture
async def client(
    backend: Backend,
    service: AsyncMock,
    aiohttp_server: AiohttpServer,
    aiohttp_client: AiohttpClient,
    request: pytest.FixtureRequest,
) -> HttpClient[web.Request, web.Application]:
    upstream = web.Application()
    upstream.router.add_get("/api/v1/users/alice", backend.verify_user)
    upstream.router.add_get("/api/v1/users/alice/permissions/tree", backend.get_tree)
    upstream.router.add_post(
        "/apis/admin/v1/users/alice/permissions/check", backend.check
    )
    server = await aiohttp_server(upstream)
    config = Config(
        server=ServerConfig(),
        platform_auth=PlatformAuthConfig(url=server.make_url("/"), token=SERVICE_TOKEN),
        kube=KubeConfig(endpoint_url="https://kubernetes.test"),
        cluster_name="cluster",
        events=None,
        admin_url=(
            server.make_url("/apis/admin/v1")
            if getattr(request, "param", True)
            else None
        ),
    )
    return await aiohttp_client(await api.create_app(config))


@pytest.mark.parametrize("client", [False], indirect=True)
async def test_auth_is_default(
    client: HttpClient[web.Request, web.Application], backend: Backend
) -> None:
    async with client.get(ENDPOINT, params=PROJECT, headers=USER_HEADERS) as response:
        assert response.status == 200
        assert [row["key"] for row in await response.json()] == ["shared"]
    assert backend.auth_calls == ["verify", "tree"]
    assert backend.admin_calls == []


async def test_admin_filters_listing_and_reads(
    client: HttpClient[web.Request, web.Application],
    service: AsyncMock,
    backend: Backend,
) -> None:
    service.get_all_secrets.return_value = [
        *(Secret(key=f"denied-{i}", **PROJECT) for i in range(100)),
        SECRET,
    ]
    async with client.get(ENDPOINT, params=PROJECT, headers=USER_HEADERS) as response:
        assert response.status == 200
        assert await response.json() == [
            {"key": "shared", "owner": "project", **PROJECT}
        ]
    assert [len(batch) for batch in backend.admin_calls] == [100, 1]

    async with client.get(
        f"{ENDPOINT}/denied-0", params=PROJECT, headers=USER_HEADERS
    ) as response:
        assert response.status == 403
        assert await response.json() == {
            "missing": [{"uri": f"{PROJECT_URI}/denied-0", "action": "read"}]
        }
    service.get_secret.assert_not_awaited()

    async with client.get(
        f"{ENDPOINT}/shared", params=PROJECT, headers=USER_HEADERS
    ) as response:
        assert response.status == 200
        assert (await response.json())["value"] == SECRET.value
    assert backend.auth_calls == ["verify"] * 3


@pytest.mark.parametrize("parent_grant", [False, True])
async def test_admin_listing_preserves_inherited_access_across_empty_path_segments(
    client: HttpClient[web.Request, web.Application],
    service: AsyncMock,
    backend: Backend,
    parent_grant: bool,
) -> None:
    project = PROJECT | {"project_name": "project//nested"}
    service.get_all_secrets.return_value = [Secret(key="shared", **project)]
    backend.readable_uris = {f"{PROJECT_URI}/nested/shared"}
    if parent_grant:
        backend.readable_uris.add(PROJECT_URI)
    async with client.get(ENDPOINT, params=project, headers=USER_HEADERS) as response:
        assert response.status == 200
        assert [row["key"] for row in await response.json()] == (
            ["shared"] if parent_grant else []
        )
    assert backend.admin_calls == [[{"uri": PROJECT_URI, "action": "read"}]]


@pytest.mark.parametrize("allow_write", [False, True])
async def test_admin_checks_project_writes(
    client: HttpClient[web.Request, web.Application],
    service: AsyncMock,
    backend: Backend,
    allow_write: bool,
) -> None:
    backend.allow_write = allow_write
    async with client.post(
        ENDPOINT,
        json={"key": SECRET.key, "value": SECRET.value, **PROJECT},
        headers=USER_HEADERS,
    ) as response:
        assert response.status == (201 if allow_write else 403)
    async with client.delete(
        f"{ENDPOINT}/shared", params=PROJECT, headers=USER_HEADERS
    ) as response:
        assert response.status == (204 if allow_write else 403)
    assert service.add_secret.await_count == int(allow_write)
    assert service.remove_secret.await_count == int(allow_write)
    assert backend.auth_calls == ["verify"] * 2
    assert backend.admin_calls == [[{"uri": PROJECT_URI, "action": "write"}]] * 2


async def test_admin_is_not_used_for_an_unverified_token(
    client: HttpClient[web.Request, web.Application], backend: Backend
) -> None:
    forged_token = jwt.encode({"identity": "alice"}, "wrong-key", algorithm="HS256")
    async with client.get(
        ENDPOINT, params=PROJECT, headers={"Authorization": f"Bearer {forged_token}"}
    ) as response:
        assert response.status == 401
    assert backend.auth_calls == ["verify"]
    assert backend.admin_calls == []


async def test_admin_failure_hides_upstream_diagnostics(
    client: HttpClient[web.Request, web.Application],
    backend: Backend,
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend.fail_admin = True
    async with client.get(ENDPOINT, params=PROJECT, headers=USER_HEADERS) as response:
        assert response.status == 502
        assert "Private upstream diagnostic" not in await response.text()
    assert "Private upstream diagnostic" not in caplog.text


async def test_empty_listing_skips_admin_check(
    client: HttpClient[web.Request, web.Application],
    service: AsyncMock,
    backend: Backend,
) -> None:
    service.get_all_secrets.return_value = []
    async with client.get(ENDPOINT, params=PROJECT, headers=USER_HEADERS) as response:
        assert response.status == 200
        assert await response.json() == []
    assert backend.auth_calls == ["verify"]
    assert backend.admin_calls == []


async def test_query_delimiter_cannot_change_write_scope(
    client: HttpClient[web.Request, web.Application],
    service: AsyncMock,
    backend: Backend,
) -> None:
    backend.allow_write = True
    async with client.delete(
        f"{ENDPOINT}/shared",
        params=PROJECT | {"project_name": "project?"},
        headers=USER_HEADERS,
    ) as response:
        assert response.status == 502
    assert backend.admin_calls == []
    service.remove_secret.assert_not_awaited()
