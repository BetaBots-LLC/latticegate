"""The Django side of the adapter tests: the protected route and a
middleware that plants a value where the adapter keeps its result. The tests
make the URL configuration (with the view decorated or not) and the
middleware list."""

from __future__ import annotations

from typing import Any

from django.http import HttpRequest, HttpResponse, JsonResponse

#: Set by the test: the fixture, which records what the route saw.
STATE: dict[str, Any] = {}


def route(request: HttpRequest) -> HttpResponse:
    answer = STATE["fixture"].saw(getattr(request, "latticegate_auth", None))
    if answer is None:
        return HttpResponse("the route ran without a verified token", status=500)
    return JsonResponse(answer)


def form(request: HttpRequest) -> HttpResponse:
    """A view outside the protected paths, as a site's own form handler: it
    relies on the session, so Django's CSRF check guards it."""
    return HttpResponse("accepted")


class PlantMiddleware:
    """Puts the case's planted value in request.latticegate_auth before the adapter runs."""

    def __init__(self, get_response: Any) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> Any:
        planted = STATE["fixture"].plant_value()
        if planted is not None:
            request.latticegate_auth = planted
        return self.get_response(request)


urlpatterns: list[Any] = []
