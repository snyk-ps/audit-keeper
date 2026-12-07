"""Configuration errors."""


class ConfigurationError(Exception):
    """Invalid configuration.

    The message names the variable and never includes a secret value.
    """
