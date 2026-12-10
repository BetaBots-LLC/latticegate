"""Optional frameworks in the tests: a missing one is a skip locally, and a
failure where LATTICEGATE_NO_SKIP=1 (CI, the release run, test-wheel.sh),
where every framework must be tested."""

from __future__ import annotations

import importlib
import os
from types import ModuleType

import pytest


def need(module: str) -> ModuleType:
    if os.environ.get("LATTICEGATE_NO_SKIP") == "1":
        return importlib.import_module(module)
    found: ModuleType = pytest.importorskip(module)
    return found
