"""Privacy connection: Tor install/run, Windows system proxy, VPN detection."""


class PrivacyError(Exception):
    """User-presentable failure; ``status`` is the HTTP status."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
