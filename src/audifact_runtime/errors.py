"""Errors returned to the caller when a tool call is not allowed to run."""


class ReceiptError(Exception):
    """Audifact did not produce a usable receipt.

    ``kind`` is ``timeout``, ``error``, or ``rejected``. The message is safe
    to show to the caller: it does not include arguments, results, or keys.
    """

    def __init__(self, message: str, *, kind: str, code: str | None = None):
        self.kind = kind
        self.code = code
        super().__init__(message)


class ToolServerError(Exception):
    """The tool server could not be reached or did not return JSON.

    The message is safe to show. It does not include arguments or results.
    """
