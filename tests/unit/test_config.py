from pathlib import Path
from typing import Any

import pytest
from apolo_events_client import EventsClientConfig
from apolo_kube_client import KubeClientAuthType
from yarl import URL

from platform_secrets.config import (
    Config,
    KubeConfig,
    PlatformAuthConfig,
    ServerConfig,
)
from platform_secrets.config_factory import EnvironConfigFactory

CA_DATA_PEM = "this-is-certificate-authority-public-key"
TOKEN = "this-is-token"


@pytest.fixture()
def cert_authority_path(tmp_path: Path) -> str:
    ca_path = tmp_path / "ca.crt"
    ca_path.write_text(CA_DATA_PEM)
    return str(ca_path)


@pytest.fixture()
def token_path(tmp_path: Path) -> str:
    token_path = tmp_path / "token"
    token_path.write_text(TOKEN)
    return str(token_path)


def test_create_default() -> None:
    environ: dict[str, Any] = {
        "NP_SECRETS_PLATFORM_AUTH_URL": "-",
        "NP_SECRETS_PLATFORM_AUTH_TOKEN": "platform-auth-token",
        "NP_SECRETS_K8S_API_URL": "https://localhost:8443",
    }
    config = EnvironConfigFactory(environ).create()
    assert config == Config(
        server=ServerConfig(host="0.0.0.0", port=8080),
        platform_auth=PlatformAuthConfig(url=None, token="platform-auth-token"),
        kube=KubeConfig(
            endpoint_url="https://localhost:8443",
            auth_type=KubeClientAuthType.NONE,
        ),
        cluster_name="",
        events=None,
    )


def test_create_custom(cert_authority_path: str, token_path: str) -> None:
    environ: dict[str, Any] = {
        "NP_SECRETS_API_HOST": "0.0.0.0",
        "NP_SECRETS_API_PORT": 8080,
        "NP_SECRETS_PLATFORM_AUTH_URL": "http://platformauthapi/api/v1",
        "NP_SECRETS_PLATFORM_AUTH_TOKEN": "platform-auth-token",
        "NP_SECRETS_PLATFORM_ADMIN_URL": "http://platform-admin:8080/apis/admin/v1",
        "NP_SECRETS_K8S_API_URL": "https://localhost:8443",
        "NP_SECRETS_K8S_AUTH_TYPE": "token",
        "NP_SECRETS_K8S_CA_PATH": cert_authority_path,
        "NP_SECRETS_K8S_TOKEN_PATH": token_path,
        "NP_SECRETS_K8S_AUTH_CERT_PATH": "/cert_path",
        "NP_SECRETS_K8S_AUTH_CERT_KEY_PATH": "/cert_key_path",
        "NP_SECRETS_K8S_CLIENT_CONN_TIMEOUT": "111",
        "NP_SECRETS_K8S_CLIENT_READ_TIMEOUT": "222",
        "NP_SECRETS_K8S_CLIENT_CONN_POOL_SIZE": "333",
        "NP_CLUSTER_NAME": "default",
    }
    config = EnvironConfigFactory(environ).create()
    assert config == Config(
        server=ServerConfig(host="0.0.0.0", port=8080),
        platform_auth=PlatformAuthConfig(
            url=URL("http://platformauthapi/api/v1"), token="platform-auth-token"
        ),
        kube=KubeConfig(
            endpoint_url="https://localhost:8443",
            cert_authority_data_pem=CA_DATA_PEM,
            auth_type=KubeClientAuthType.TOKEN,
            token=TOKEN,
            token_path=token_path,
            auth_cert_path="/cert_path",
            auth_cert_key_path="/cert_key_path",
            client_conn_timeout_s=111,
            client_read_timeout_s=222,
            client_conn_pool_size=333,
        ),
        cluster_name="default",
        events=None,
        admin_url=URL("http://platform-admin:8080/apis/admin/v1"),
    )


@pytest.mark.parametrize(
    "value",
    [
        "platform-admin:8080/apis/admin/v1",
        "http://example.test?",
        "http://example.test#",
        "http://user:password@example.test",
        "http://example.test:bad",
    ],
)
def test_create_rejects_invalid_admin_url(value: str) -> None:
    environ = {
        "NP_SECRETS_PLATFORM_AUTH_URL": "-",
        "NP_SECRETS_PLATFORM_AUTH_TOKEN": TOKEN,
        "NP_SECRETS_K8S_API_URL": "https://localhost:8443",
        "NP_SECRETS_PLATFORM_ADMIN_URL": value,
    }
    with pytest.raises(ValueError, match="NP_SECRETS_PLATFORM_ADMIN_URL") as exc:
        EnvironConfigFactory(environ).create()
    assert value not in str(exc.value)


def test_admin_requires_authentication() -> None:
    environ = {
        "NP_SECRETS_PLATFORM_AUTH_URL": "-",
        "NP_SECRETS_PLATFORM_AUTH_TOKEN": TOKEN,
        "NP_SECRETS_K8S_API_URL": "https://localhost:8443",
        "NP_SECRETS_PLATFORM_ADMIN_URL": "https://admin.example.test",
    }
    with pytest.raises(ValueError, match="Platform Auth URL"):
        EnvironConfigFactory(environ).create()


def test_create_with_events() -> None:
    environ: dict[str, Any] = {
        "NP_SECRETS_PLATFORM_AUTH_URL": "-",
        "NP_SECRETS_PLATFORM_AUTH_TOKEN": "platform-auth-token",
        "NP_SECRETS_K8S_API_URL": "https://localhost:8443",
        "PLATFORM_EVENTS_URL": "http://platform-events:8080/apis/events",
        "PLATFORM_EVENTS_TOKEN": "events-token",
        "NP_CLUSTER_NAME": "apolo-main",
    }
    config = EnvironConfigFactory(environ).create()
    assert config == Config(
        server=ServerConfig(host="0.0.0.0", port=8080),
        platform_auth=PlatformAuthConfig(url=None, token="platform-auth-token"),
        kube=KubeConfig(
            endpoint_url="https://localhost:8443",
            auth_type=KubeClientAuthType.NONE,
        ),
        cluster_name="apolo-main",
        events=EventsClientConfig(
            url=URL("http://platform-events:8080/apis/events"),
            token="events-token",
            name="platform-secrets-apolo-main",
        ),
    )


def test_create_events_requires_cluster_name() -> None:
    environ: dict[str, Any] = {
        "NP_SECRETS_PLATFORM_AUTH_URL": "-",
        "NP_SECRETS_PLATFORM_AUTH_TOKEN": "platform-auth-token",
        "NP_SECRETS_K8S_API_URL": "https://localhost:8443",
        "PLATFORM_EVENTS_URL": "http://platform-events:8080/apis/events",
        "PLATFORM_EVENTS_TOKEN": "events-token",
    }
    with pytest.raises(ValueError, match="NP_CLUSTER_NAME"):
        EnvironConfigFactory(environ).create()
