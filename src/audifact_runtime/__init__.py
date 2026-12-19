"""Require an Audifact receipt before a tool call runs."""

from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import GateResult, gate_tool_call

__version__ = "0.1.0"

__all__ = [
    "GateResult",
    "ReceiptError",
    "gate_tool_call",
    "__version__",
]
