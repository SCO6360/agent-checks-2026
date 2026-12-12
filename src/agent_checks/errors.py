class AgentChecksError(Exception):
    """Base error for user-facing failures."""


class ConfigError(AgentChecksError):
    pass


class RemoteNotAllowedError(AgentChecksError):
    pass
