"""Optional YAML settings source.

The file holds non-secret settings only. A secret key is rejected and its
value is never copied into an error message.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic_settings import PydanticBaseSettingsSource

from config.errors import ConfigurationError

SECRET_FIELDS = frozenset({"snyk_token", "authorization", "token", "password"})


class YamlSettingsSource(PydanticBaseSettingsSource):
    """Read a YAML mapping and reject secret keys.

    Args:
        settings_cls: The settings class being built.
        path: YAML file to read. ``None`` or a missing file yields no values.
    """

    def __init__(self, settings_cls: type, path: Path | None) -> None:
        super().__init__(settings_cls)
        self.path = path

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        """Return one field from the YAML file.

        Args:
            field: Pydantic field.
            field_name: Field name.

        Returns:
            The value, the field name, and whether the value is complex.
        """
        data = self._mapping()
        return data.get(field_name), field_name, isinstance(data.get(field_name), (dict, list))

    def __call__(self) -> dict[str, Any]:
        """Return every non-secret value from the file.

        Returns:
            Field names mapped to raw YAML values.

        Raises:
            ConfigurationError: The file is not a mapping or contains a secret.
        """
        return self._mapping()

    def _mapping(self) -> dict[str, Any]:
        if self.path is None or not self.path.exists():
            return {}
        loaded = yaml.safe_load(self.path.read_text(encoding="utf-8"))
        if loaded is None:
            return {}
        if not isinstance(loaded, dict):
            raise ConfigurationError(f"{self.path}: configuration file must be a mapping")
        secrets: list[str] = []
        values: dict[str, Any] = {}
        for key, value in loaded.items():
            field_name = str(key).lower()
            if field_name in SECRET_FIELDS:
                secrets.append(str(key))
                continue
            values[field_name] = value
        if secrets:
            names = ", ".join(secrets)
            raise ConfigurationError(
                f"secrets must come from the environment, not the config file: {names}"
            )
        return values
