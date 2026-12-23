"""Shared data models for Aegis Shield."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import Enum


class Verdict(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    ERROR = "error"


@dataclass
class LayerResult:
    """Output of one detection layer."""
    name: str                 # "signature" | "heuristic" | "ml"
    score: float = 0.0        # 0-100
    hit: bool = False
    detail: str = ""
    reasons: list[str] = field(default_factory=list)


@dataclass
class Finding:
    path: str
    sha256: str = ""
    size: int = 0
    verdict: Verdict = Verdict.CLEAN
    score: float = 0.0
    threat_name: str = ""
    category: str = ""        # e.g. test-file, trojan, ransomware, pua, script, phishing
    layers: dict[str, LayerResult] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)
    action: str = "none"      # none | reported | quarantined | blocked

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d
