"""Settings, read once from the environment."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    base_url: str
    secret_key: str
    token_key: str
    admin_password: str
    db_path: str
    x_client_id: str
    x_client_secret: str
    threads_app_id: str
    threads_app_secret: str
    meta_app_id: str
    meta_app_secret: str
    meta_graph_version: str
    tiktok_client_key: str = ""
    tiktok_client_secret: str = ""
    linkedin_client_id: str = ""
    linkedin_client_secret: str = ""
    customer_networks: tuple = ("tiktok",)
    contact_email: str = ""
    timezone: str = "America/New_York"
    scheduler: bool = False
    meta_insights: bool = False

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env

        def get(name, default=""):
            return (env.get(name) or default).strip()

        return cls(
            base_url=get("HUB_BASE_URL", "http://127.0.0.1:5010").rstrip("/"),
            secret_key=get("HUB_SECRET_KEY"),
            token_key=get("HUB_TOKEN_KEY"),
            admin_password=get("HUB_ADMIN_PASSWORD"),
            db_path=get("HUB_DB_PATH", "hub.db"),
            x_client_id=get("X_CLIENT_ID"),
            x_client_secret=get("X_CLIENT_SECRET"),
            threads_app_id=get("THREADS_APP_ID"),
            threads_app_secret=get("THREADS_APP_SECRET"),
            meta_app_id=get("META_APP_ID"),
            meta_app_secret=get("META_APP_SECRET"),
            meta_graph_version=get("META_GRAPH_VERSION", "v27.0"),
            tiktok_client_key=get("TIKTOK_CLIENT_KEY"),
            tiktok_client_secret=get("TIKTOK_CLIENT_SECRET"),
            linkedin_client_id=get("LINKEDIN_CLIENT_ID"),
            linkedin_client_secret=get("LINKEDIN_CLIENT_SECRET"),
            customer_networks=tuple(n.strip() for n in get("HUB_CUSTOMER_NETWORKS", "tiktok").split(",")
                                    if n.strip()),
            contact_email=get("HUB_CONTACT_EMAIL"),
            timezone=get("HUB_TIMEZONE", "America/New_York"),
            scheduler=get("HUB_SCHEDULER", "on").lower() not in ("off", "0", "no", "false"),
            meta_insights=get("META_INSIGHTS", "off").lower() in ("on", "1", "yes", "true"),
        )

    def missing_required(self):
        """Names of settings the app cannot safely start without."""
        required = {
            "HUB_SECRET_KEY": self.secret_key,
            "HUB_TOKEN_KEY": self.token_key,
            "HUB_ADMIN_PASSWORD": self.admin_password,
        }
        return [name for name, value in required.items() if not value]

    def callback_url(self, provider):
        return f"{self.base_url}/callback/{provider}"
