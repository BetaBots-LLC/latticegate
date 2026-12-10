"""Test configuration: Django's settings, made once per process, for the
Django adapter's tests (each test overrides MIDDLEWARE and the URLs)."""

from __future__ import annotations

import importlib.util

if importlib.util.find_spec("django") is not None:
    import django
    from django.conf import settings

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            ALLOWED_HOSTS=["127.0.0.1", "localhost", "testserver"],
            SECRET_KEY="latticegate-tests-only",
            ROOT_URLCONF="django_app",
            MIDDLEWARE=[],
            INSTALLED_APPS=[],
            USE_TZ=True,
            LOGGING_CONFIG=None,
        )
        django.setup()


def pytest_report_header() -> str:
    import latticegate

    return f"latticegate {latticegate.__version__} from {latticegate.__file__}"


def pytest_sessionstart() -> None:
    """With LATTICEGATE_EXPECT_INSTALLED=1 (the wheel tests), refuse to test
    anything but an installed package: not the source tree."""
    import os

    import latticegate

    if os.environ.get("LATTICEGATE_EXPECT_INSTALLED") == "1" and "site-packages" not in latticegate.__file__:
        raise RuntimeError(f"testing {latticegate.__file__}, not the installed wheel")
