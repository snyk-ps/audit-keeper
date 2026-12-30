"""Configuration loading, precedence, and validation."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from config.errors import ConfigurationError
from config.yaml_source import YamlSettingsSource

_yaml_path: ContextVar[Path | None] = ContextVar("audit_keeper_yaml_path", default=None)

_LIST_FIELDS = (
    "snyk_org_ids",
    "snyk_products",
    "snyk_project_origins",
    "snyk_issue_statuses",
)
_ISSUE_STATUSES = {"Open", "Resolved", "Ignored"}
_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


class Settings(BaseSettings):
    """Resolved Audit Keeper settings.

    Precedence, highest first: values passed to the constructor (CLI),
    process environment, ``.env``, the optional YAML file, then defaults.
    """

    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    snyk_token: SecretStr
    snyk_api_base: str = "https://api.us.snyk.io"
    snyk_group_id: str
    snyk_org_ids: Annotated[list[str], NoDecode] = Field(default_factory=list)
    snyk_products: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["Snyk Code", "Snyk Open Source"]
    )
    snyk_project_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)
    snyk_issue_statuses: Annotated[list[str], NoDecode] = Field(default_factory=list)
    snyk_introduced_from: str = "2015-01-01"
    output_sink: str = "local"
    output_dir: Path = Path("./out")
    state_dir: Path = Path("./state")
    azure_storage_account_url: str | None = None
    azure_container: str | None = None
    log_level: str = "INFO"
    http_connect_timeout_seconds: float = 10
    http_read_timeout_seconds: float = 60
    http_max_attempts: int = 5
    collector_timeout_seconds: float = 3600
    export_poll_interval_seconds: float = 10
    export_poll_timeout_seconds: float = 2700
    export_post_limit_per_hour: int = 20
    audit_log_lookback_days: int = 90
    audit_log_include_orgs: bool = False
    inventory_concurrency: int = 5
    ignores_enabled: bool = True
    ignores_include_expired: bool = True
    ignores_approval_from_audit_logs: bool = True
    snyk_api_version_export: str = "2024-10-15"
    snyk_api_version_audit_logs: str = "2024-04-29"
    snyk_api_version_orgs: str = "2026-03-25"
    snyk_api_version_projects: str = "2026-03-25"
    snyk_api_version_targets: str = "2026-03-25"
    snyk_api_version_self: str = "2026-03-25"
    snyk_api_version_policies: str = "2024-10-15"

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: Any,
        env_settings: Any,
        dotenv_settings: Any,
        file_secret_settings: Any,
    ) -> tuple[Any, ...]:
        """Return sources in precedence order, highest first.

        Args:
            settings_cls: Settings class.
            init_settings: Constructor values, used for CLI flags.
            env_settings: Process environment.
            dotenv_settings: ``.env`` file.
            file_secret_settings: Unused secrets directory source.

        Returns:
            The sources pydantic-settings consults.
        """
        del file_secret_settings
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            YamlSettingsSource(settings_cls, _yaml_path.get()),
        )

    @field_validator(*_LIST_FIELDS, mode="before")
    @classmethod
    def _split_csv(cls, value: Any) -> Any:
        """Split a comma-separated string and drop empty items."""
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return value

    @field_validator("snyk_issue_statuses")
    @classmethod
    def _statuses(cls, value: list[str]) -> list[str]:
        """Reject issue statuses the Export API does not accept."""
        unknown = [item for item in value if item not in _ISSUE_STATUSES]
        if unknown:
            raise ValueError("allowed values are Open, Resolved, Ignored")
        return value

    @field_validator("output_sink", mode="before")
    @classmethod
    def _sink(cls, value: Any) -> Any:
        """Reject an unknown output sink."""
        if value not in {"local", "azure"}:
            raise ValueError("allowed values are local, azure")
        return value

    @field_validator("log_level")
    @classmethod
    def _level(cls, value: str) -> str:
        """Normalise and check the log level."""
        upper = value.upper()
        if upper not in _LOG_LEVELS:
            raise ValueError("allowed values are DEBUG, INFO, WARNING, ERROR, CRITICAL")
        return upper

    @field_validator("snyk_api_base")
    @classmethod
    def _base(cls, value: str) -> str:
        """Drop a trailing slash so URL joins stay single."""
        return value.rstrip("/")

    @field_validator("export_poll_interval_seconds")
    @classmethod
    def _poll_interval(cls, value: float) -> float:
        """Keep the export poll interval inside the supported range."""
        if not 5 <= value <= 30:
            raise ValueError("must be between 5 and 30")
        return value

    @field_validator("export_post_limit_per_hour")
    @classmethod
    def _post_limit(cls, value: int) -> int:
        """Refuse a budget above the API limit of 20 POSTs per hour."""
        if not 1 <= value <= 20:
            raise ValueError("must be between 1 and 20")
        return value

    @model_validator(mode="after")
    def _azure_settings(self) -> Settings:
        """Require Azure settings only when that sink is selected."""
        if self.output_sink != "azure":
            return self
        problems: list[str] = []
        url = self.azure_storage_account_url or ""
        if not url.startswith("https://"):
            problems.append("AZURE_STORAGE_ACCOUNT_URL must be an https URL")
        if not self.azure_container:
            problems.append("AZURE_CONTAINER is missing")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    def non_secret_dict(self) -> dict[str, Any]:
        """Return settings that may be hashed, logged, or written down.

        Returns:
            JSON-ready settings without the token.
        """
        payload = self.model_dump(mode="json")
        payload.pop("snyk_token", None)
        return payload

    def __repr__(self) -> str:
        return "Settings(snyk_token='[REDACTED]')"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass
class LoadedSettings:
    """Settings plus the source that supplied each field."""

    settings: Settings
    sources: dict[str, str]


def load_settings(
    *,
    cli: dict[str, Any] | None = None,
    env_file: Path | None = None,
    yaml_file: Path | None = None,
    yaml_required: bool = False,
) -> LoadedSettings:
    """Load and validate settings.

    Args:
        cli: Constructor overrides. Only keys the user set belong here.
        env_file: ``.env`` path. A missing file is ignored.
        yaml_file: Optional YAML path.
        yaml_required: When true, a missing YAML file is an error. The CLI
            sets this only when ``--config`` was passed.

    Returns:
        Validated settings and the winning source of each field.

    Raises:
        ConfigurationError: Validation failed or the config file is invalid.
            The message names variables and does not echo secret values.
    """
    if yaml_required and (yaml_file is None or not yaml_file.exists()):
        raise ConfigurationError(f"configuration file not found: {yaml_file}")
    token = _yaml_path.set(yaml_file if yaml_file and yaml_file.exists() else None)
    try:
        settings = Settings(**(cli or {}), _env_file=env_file)
    except ValidationError as exc:
        raise ConfigurationError(format_validation_error(exc)) from exc
    except ConfigurationError:
        raise
    finally:
        _yaml_path.reset(token)
    return LoadedSettings(settings=settings, sources=_sources(cli or {}, env_file, yaml_file))


def format_validation_error(exc: ValidationError) -> str:
    """Turn a validation error into one line per variable.

    Args:
        exc: The pydantic error.

    Returns:
        Lines of ``NAME: problem``. Input values are not included.
    """
    lines: list[str] = []
    for error in exc.errors():
        location = error.get("loc") or ()
        name = _env_name(location) if location else "configuration"
        message = str(error.get("msg", "invalid"))
        prefix = "Value error, "
        if message.startswith(prefix):
            message = message[len(prefix) :]
        if error.get("type") == "missing":
            lines.append(f"{name}: missing")
        else:
            lines.append(f"{name}: {message}")
    return "\n".join(lines)


def _env_name(location: tuple[Any, ...]) -> str:
    return str(location[0]).upper()


def _sources(cli: dict[str, Any], env_file: Path | None, yaml_file: Path | None) -> dict[str, str]:
    """Record the highest source that set each field."""
    import os

    from dotenv import dotenv_values

    fields = set(Settings.model_fields)
    yaml_values: dict[str, Any] = {}
    if yaml_file is not None and yaml_file.exists():
        yaml_values = {
            key: value
            for key, value in YamlSettingsSource(Settings, yaml_file)().items()
            if key in fields
        }
    file_values: dict[str, Any] = {}
    if env_file is not None and env_file.exists():
        file_values = {str(key).lower(): value for key, value in dotenv_values(env_file).items() if key}
    env_values = {key.lower(): value for key, value in os.environ.items() if key.lower() in fields}
    cli_values = {key: value for key, value in cli.items() if key in fields}
    sources: dict[str, str] = {}
    for field in fields:
        if field in cli_values:
            sources[field] = "cli"
        elif field in env_values and env_values[field] not in (None, ""):
            sources[field] = "environment"
        elif field in file_values and file_values[field] not in (None, ""):
            sources[field] = "dotenv"
        elif field in yaml_values:
            sources[field] = "yaml"
        else:
            sources[field] = "default"
    return sources
