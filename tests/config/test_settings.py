"""Tests for configuration precedence and validation."""

from pathlib import Path

import pytest

from config.errors import ConfigurationError
from config.settings import load_settings


def _required(monkeypatch: pytest.MonkeyPatch, **extra: str) -> None:
    monkeypatch.setenv("SNYK_TOKEN", "snyk-test-token-do-not-log")
    monkeypatch.setenv("SNYK_GROUP_ID", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only the required variables are needed."""
    _required(monkeypatch)
    settings = load_settings().settings
    assert settings.snyk_api_base == "https://api.us.snyk.io"
    assert settings.snyk_products == ["Snyk Code", "Snyk Open Source"]
    assert settings.output_sink == "local"
    assert settings.output_dir == Path("./out")


def test_environment_overrides_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Process environment wins over .env."""
    _required(monkeypatch, OUTPUT_DIR="./from-env")
    env_file = tmp_path / ".env"
    env_file.write_text("OUTPUT_DIR=./from-dotenv\n", encoding="utf-8")
    loaded = load_settings(env_file=env_file)
    assert loaded.settings.output_dir == Path("./from-env")
    assert loaded.sources["output_dir"] == "environment"


def test_dotenv_overrides_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """ .env wins over the YAML file."""
    _required(monkeypatch)
    yaml_file = tmp_path / "audit.yaml"
    yaml_file.write_text("log_level: DEBUG\n", encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("LOG_LEVEL=WARNING\n", encoding="utf-8")
    loaded = load_settings(env_file=env_file, yaml_file=yaml_file)
    assert loaded.settings.log_level == "WARNING"
    assert loaded.sources["log_level"] == "dotenv"


def test_yaml_overrides_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """YAML wins when no environment value is set."""
    _required(monkeypatch)
    yaml_file = tmp_path / "audit.yaml"
    yaml_file.write_text("log_level: DEBUG\n", encoding="utf-8")
    loaded = load_settings(yaml_file=yaml_file)
    assert loaded.settings.log_level == "DEBUG"
    assert loaded.sources["log_level"] == "yaml"


def test_cli_overrides_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Constructor values, used for CLI flags, win over the environment."""
    _required(monkeypatch, OUTPUT_DIR="./from-env")
    loaded = load_settings(cli={"output_dir": "./from-cli"})
    assert loaded.settings.output_dir == Path("./from-cli")
    assert loaded.sources["output_dir"] == "cli"


def test_missing_yaml_is_optional(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A default YAML path that does not exist is not an error."""
    _required(monkeypatch)
    load_settings(yaml_file=tmp_path / "missing.yaml")


def test_explicit_missing_yaml_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``--config`` pointing at a missing file fails and names the path."""
    _required(monkeypatch)
    missing = tmp_path / "missing.yaml"
    with pytest.raises(ConfigurationError, match="missing.yaml"):
        load_settings(yaml_file=missing, yaml_required=True)


def test_missing_token_names_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing token fails and the message names it without a value."""
    monkeypatch.setenv("SNYK_GROUP_ID", "group")
    with pytest.raises(ConfigurationError, match="SNYK_TOKEN: missing") as exc_info:
        load_settings()
    assert "snyk-test" not in str(exc_info.value)


def test_missing_group_names_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing Group id fails and names the variable."""
    monkeypatch.setenv("SNYK_TOKEN", "snyk-test-token-do-not-log")
    with pytest.raises(ConfigurationError, match="SNYK_GROUP_ID: missing"):
        load_settings()


def test_invalid_sink_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unknown enumerated values name the variable and the allowed values."""
    _required(monkeypatch, OUTPUT_SINK="s3")
    with pytest.raises(ConfigurationError, match="OUTPUT_SINK"):
        load_settings()
    monkeypatch.setenv("OUTPUT_SINK", "local")
    monkeypatch.setenv("SNYK_ISSUE_STATUSES", "Closed")
    with pytest.raises(ConfigurationError, match="SNYK_ISSUE_STATUSES"):
        load_settings()


def test_secret_in_yaml_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A token in the YAML file is rejected and its value is not echoed."""
    _required(monkeypatch)
    yaml_file = tmp_path / "audit.yaml"
    yaml_file.write_text("snyk_token: super-secret-value\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="secrets must come from the environment") as exc_info:
        load_settings(yaml_file=yaml_file)
    assert "super-secret-value" not in str(exc_info.value)


def test_azure_container_required_only_for_azure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Azure settings are validated only when that sink is selected."""
    _required(monkeypatch)
    load_settings()
    monkeypatch.setenv("OUTPUT_SINK", "azure")
    with pytest.raises(ConfigurationError, match="AZURE_CONTAINER"):
        load_settings()


def test_azure_url_must_be_https(monkeypatch: pytest.MonkeyPatch) -> None:
    """An http account URL is rejected by name."""
    _required(monkeypatch, OUTPUT_SINK="azure", AZURE_STORAGE_ACCOUNT_URL="http://example", AZURE_CONTAINER="vault")
    with pytest.raises(ConfigurationError, match="AZURE_STORAGE_ACCOUNT_URL"):
        load_settings()


def test_repr_redacts_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """The settings text does not contain the token."""
    _required(monkeypatch)
    text = repr(load_settings().settings)
    assert "snyk-test-token-do-not-log" not in text
    assert "[REDACTED]" in text


def test_products_keep_case_and_drop_blanks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Product values are stripped and not case-folded."""
    _required(monkeypatch, SNYK_PRODUCTS=" Snyk Code , Snyk Open Source ")
    assert load_settings().settings.snyk_products == ["Snyk Code", "Snyk Open Source"]
