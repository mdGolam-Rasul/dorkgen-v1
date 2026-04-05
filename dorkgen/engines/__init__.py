"""
engines/__init__.py — engine registry.

To add a new engine:
  1. Create dorkgen/engines/myengine.py  (subclass BaseEngine)
  2. Import it here and add to ALL_ENGINES
"""

from .base import BaseEngine, DorkQuery
from .shodan import ShodanEngine
from .zoomeye import ZoomEyeEngine
from .fofa import FofaEngine
from .censys import CensysEngine
from .hunt import HuntEngine
from .netlas import NetlasEngine

ALL_ENGINES: list[BaseEngine] = [
    ShodanEngine(),
    ZoomEyeEngine(),
    FofaEngine(),
    CensysEngine(),
    HuntEngine(),
    NetlasEngine(),
]

ENGINE_MAP: dict[str, BaseEngine] = {e.name: e for e in ALL_ENGINES}

__all__ = [
    "BaseEngine",
    "DorkQuery",
    "ALL_ENGINES",
    "ENGINE_MAP",
]
