"""Windows tools: process inspector, system inspector, system cleaner, network inspector, reports, support.

Every Windows-only call (registry, ctypes, subprocess, psutil) is behind an injectable object so the
modules are testable on any platform and the tests never touch the real system.
"""
from .common import ToolError

__all__ = ["ToolError"]
