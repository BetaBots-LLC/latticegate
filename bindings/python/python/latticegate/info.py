"""What this build is, how mature it is, and what it does not protect against."""

from __future__ import annotations

from dataclasses import dataclass

from . import _core

__all__ = ["WARNINGS", "Info", "info"]

#: The honest-labelling statements, also printed in the README.
WARNINGS: tuple[str, ...] = (
    "Experimental and unaudited: the ML-DSA code has not been independently audited and is not FIPS 140-3 "
    "validated. Do not rely on it to protect production secrets.",
    "No timing guarantee: the Rust core avoids secret-dependent branches, memory accesses and divisions at "
    "the source level, and the compiled code is checked for some targets only; nothing guarantees constant "
    "time on the machine you run.",
    "Private keys stay in Rust memory, which is wiped when the key object is collected; but Python cannot wipe "
    "the strings a key came from or was exported to (a private JWK read from the environment or a file, or "
    "returned by export_private_jwk()). Any code in the same process can read them.",
    "Randomness comes from the operating system (getrandom) at each call; there is no fallback.",
    "Keep long-term private keys on a server or in a secret manager, never in source code or logs.",
)


@dataclass(frozen=True)
class Info:
    """See :func:`info`."""

    #: The version of the package.
    version: str
    #: The version of the Rust crates compiled into it.
    core_version: str
    #: Which code does the work.
    implementation: str
    maturity: str
    audited: bool
    validated: bool
    constant_time: bool
    #: The JWS algorithms this build signs and verifies.
    algorithms: tuple[str, ...]
    #: What this build does not protect against. Show these to whoever decides to use it.
    warnings: tuple[str, ...]


def info() -> Info:
    """Describes this build: the Rust core (``latticegate-jose`` and
    ``latticegate-tower``, compiled with PyO3), its maturity, and its
    warnings."""
    return Info(
        version=_core.__version__,
        core_version=_core.__version__,
        implementation="the latticegate Rust core (latticegate-jose, latticegate-tower, latticegate-mldsa), "
        "compiled into latticegate._core with PyO3",
        maturity="experimental - unaudited",
        audited=False,
        validated=False,
        constant_time=False,
        algorithms=("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
        warnings=WARNINGS,
    )
