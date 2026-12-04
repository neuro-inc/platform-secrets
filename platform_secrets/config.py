from dataclasses import dataclass, field

from apolo_events_client import EventsClientConfig
from apolo_kube_client import KubeConfig
from yarl import URL


@dataclass(frozen=True)
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 8080


@dataclass(frozen=True)
class PlatformAuthConfig:
    url: URL | None
    token: str = field(repr=False)


@dataclass(frozen=True)
class Config:
    server: ServerConfig
    platform_auth: PlatformAuthConfig
    kube: KubeConfig
    cluster_name: str
    events: EventsClientConfig | None
    admin_url: URL | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.admin_url is not None and self.platform_auth.url is None:
            raise ValueError("Admin permissions require a Platform Auth URL.")
