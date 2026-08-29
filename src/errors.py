"""Cross-layer process exit categories."""


EX_CONFIG = 78


class DaemonConfigurationError(RuntimeError):
    """A daemon configuration failure that retrying cannot repair."""
