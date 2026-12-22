import json
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import urlencode

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient as HttpClient
from aiohttp.test_utils import make_mocked_request
from jose import jwt
from neuro_admin_client import AdminClient
from neuro_admin_client import Permission as AdminPermission
from neuro_auth_client import (
    AuthClient,
    ClientAccessSubTreeView,
    ClientSubTreeViewRoot,
    Permission,
    User,
)
from pytest_aiohttp.plugin import AiohttpClient, AiohttpServer
from yarl import URL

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


@dataclass
class Access:
    app: web.Application
    grant: Permission | None = None

    async def tree(self, username: str, resource: str) -> ClientSubTreeViewRoot:
        assert username == "alice"
        assert resource == "secret://cluster"
        root = ClientAccessSubTreeView("deny", {})
        if self.grant and self.grant.uri.startswith(resource + "/"):
            node = root
            for part in URL(self.grant.uri).path.strip("/").split("/"):
                node.children[part] = ClientAccessSubTreeView("deny", {})
                node = node.children[part]
            node.action = self.grant.action
        return ClientSubTreeViewRoot("secret", "/cluster", root)

    async def missing(
        self, username: str, permissions: Sequence[Permission | AdminPermission]
    ) -> list[Permission | AdminPermission]:
        assert username == "alice"
        return [
            p
            for p in permissions
            if not self.grant
            or not self.grant.check_action_allowed(p.action)
            or not (str(p.uri) + "/").startswith(self.grant.uri + "/")
        ]

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = USER_TOKEN,
        query: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
    ) -> web.Response:
        if query:
            path += "?" + urlencode(query)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        payload = MagicMock()
        payload.readany = AsyncMock(side_effect=[json.dumps(body).encode(), b""])
        request = make_mocked_request(method, path, headers=headers, payload=payload)
        try:
            response = await self.app._handle(request)
        except web.HTTPException as exc:
            return exc
        assert isinstance(response, web.Response)
        return response


@pytest.fixture(params=["auth", "admin"])
async def access(
    request: pytest.FixtureRequest, service: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[Access]:
    config = Config(
        server=ServerConfig(),
        platform_auth=PlatformAuthConfig(
            url=URL("https://auth.test"), token=SERVICE_TOKEN
        ),
        kube=KubeConfig(endpoint_url="https://kubernetes.test"),
        cluster_name="cluster",
        events=None,
        admin_url=URL("https://admin.test") if request.param == "admin" else None,
    )
    app = await api.create_app(config)
    access = Access(app)

    async def verify_user(name: str, token: str) -> User | None:
        if name == "alice" and token == USER_TOKEN:
            return User(name)
        return None

    monkeypatch.setattr(AuthClient, "get_user", AsyncMock(side_effect=verify_user))
    monkeypatch.setattr(AuthClient, "get_permissions_tree", access.tree)
    monkeypatch.setattr(AuthClient, "get_missing_permissions", access.missing)
    monkeypatch.setattr(AdminClient, "get_missing_user_permissions", access.missing)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        yield access
    finally:
        await runner.cleanup()


def fail_on_server_error(response: web.Response) -> None:
    if response.status >= 500:
        pytest.fail(f"server error {response.status}: {response.text}")


ITEM = f"{ENDPOINT}/shared"
BODY = {"key": SECRET.key, "value": SECRET.value, **PROJECT}
OPERATIONS = [
    ("GET", ENDPOINT),
    ("HEAD", ENDPOINT),
    ("POST", ENDPOINT),
    ("GET", ITEM),
    ("HEAD", ITEM),
    ("DELETE", ITEM),
]


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("path", ["/ping", "/api/v1/ping", "/api/v1/secured-ping"])
async def test_ping_access(access: Access, method: str, path: str) -> None:
    response = await access.request(method, path, token=None)
    assert response.status == (401 if path.endswith("secured-ping") else 200)
    assert (await access.request(method, path)).status == 200


@pytest.mark.parametrize(("method", "path"), OPERATIONS)
@pytest.mark.parametrize(
    "token",
    [None, jwt.encode({"identity": "alice"}, "wrong-key", algorithm="HS256")],
    ids=["missing", "unverified"],
)
async def test_credentials_required(
    access: Access, service: AsyncMock, method: str, path: str, token: str | None
) -> None:
    access.grant = Permission(PROJECT_URI, "write")
    response = await access.request(method, path, token=token, query=PROJECT, body=BODY)
    assert response.status == 401
    assert not service.mock_calls


@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", ENDPOINT), ("GET", ITEM), ("HEAD", ITEM), ("DELETE", ITEM)],
)
@pytest.mark.parametrize(
    ("grant", "target"),
    [
        pytest.param(None, PROJECT, id="no-grant"),
        pytest.param(PROJECT_URI, PROJECT | {"project_name": "other"}, id="project"),
        pytest.param(PROJECT_URI, PROJECT | {"org_name": "other"}, id="org"),
        pytest.param("secret://elsewhere/org/project", PROJECT, id="cluster"),
    ],
)
async def test_tenant_isolation(
    access: Access,
    service: AsyncMock,
    method: str,
    path: str,
    grant: str | None,
    target: dict[str, str],
) -> None:
    if grant:
        access.grant = Permission(grant, "write")
    response = await access.request(
        method,
        path,
        query=PROJECT if method == "POST" else target,
        body=BODY | target if method == "POST" else BODY,
    )
    fail_on_server_error(response)
    assert response.status == 403
    assert not service.mock_calls


@pytest.mark.parametrize(("method", "path"), [("POST", ENDPOINT), ("DELETE", ITEM)])
async def test_read_only(
    access: Access, service: AsyncMock, method: str, path: str
) -> None:
    access.grant = Permission(PROJECT_URI, "read")
    response = await access.request(method, path, query=PROJECT, body=BODY)
    assert response.status == 403
    assert not service.mock_calls


async def test_key_scope(access: Access, service: AsyncMock) -> None:
    access.grant = Permission(f"{PROJECT_URI}/shared", "read")
    service.get_all_secrets.return_value = [SECRET, Secret(key="private", **PROJECT)]
    response = await access.request("GET", ENDPOINT, query=PROJECT)
    assert response.status == 200
    assert json.loads(response.text or "") == [
        {"key": "shared", "owner": "project", **PROJECT}
    ]
    response = await access.request(
        "GET", f"{ENDPOINT}/private", query=PROJECT, body=BODY
    )
    assert response.status == 403
    service.get_secret.assert_not_awaited()
    response = await access.request(
        "GET", ITEM, query=PROJECT, body=BODY | {"key": "private"}
    )
    assert response.status == 200
    service.get_secret.assert_awaited_once_with(Secret(key="shared", **PROJECT))


async def test_write_target(access: Access, service: AsyncMock) -> None:
    access.grant = Permission(PROJECT_URI, "write")
    other = {"org_name": "other", "project_name": "elsewhere", "key": "private"}
    response = await access.request("POST", ENDPOINT, query=PROJECT, body=BODY | other)
    assert response.status == 403
    response = await access.request(
        "DELETE", ITEM, query={"org_name": "other", "project_name": "elsewhere"}
    )
    assert response.status == 403
    assert not service.mock_calls
    response = await access.request("POST", ENDPOINT, query=other, body=BODY)
    assert response.status == 201
    service.add_secret.assert_awaited_once_with(SECRET)
    response = await access.request("DELETE", ITEM, query=PROJECT, body=other)
    assert response.status == 204
    service.remove_secret.assert_awaited_once_with(Secret(key="shared", **PROJECT))


@pytest.mark.parametrize("method", ["GET", "DELETE", "POST"])
@pytest.mark.parametrize(
    ("key", "item_status"),
    [
        (".", 400),
        ("..", 400),
        ("%2e%2e", 400),
        ("a%2Fb", 400),
        ("a%5Cb", 400),
        ("a//b", 404),
        ("", 404),
        ("/absolute", 404),
        ("../sibling", 404),
    ],
)
async def test_invalid_key(
    access: Access, service: AsyncMock, method: str, key: str, item_status: int
) -> None:
    access.grant = Permission(PROJECT_URI, "write")
    path = ENDPOINT if method == "POST" else f"{ENDPOINT}/{key}"
    response = await access.request(
        method, path, query=PROJECT, body=BODY | {"key": key}
    )
    assert response.status == (400 if method == "POST" else item_status)
    assert not service.mock_calls


@pytest.mark.parametrize(("method", "path"), OPERATIONS)
async def test_empty_project_is_rejected(
    access: Access, service: AsyncMock, method: str, path: str
) -> None:
    access.grant = Permission(PROJECT_URI, "write")
    target = PROJECT | {"project_name": ""}
    response = await access.request(method, path, query=target, body=BODY | target)
    assert response.status == 400
    assert not service.mock_calls
