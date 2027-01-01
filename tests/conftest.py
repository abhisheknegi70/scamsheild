"""Shared test setup.

The FastAPI test client sends "Host: testserver"; the API only answers to the hosts in
config/api.yaml, so "testserver" is added for the test session only.

The API rate limiter is switched OFF for every test except those marked
`@pytest.mark.rate_limit`: the suite sends many requests from one test client, which would
otherwise hit the per-client limit and fail for reasons unrelated to the test.
"""

import pytest


@pytest.fixture(autouse=True, scope="session")
def _allow_test_client_host():
    from scamshield.api import main
    main.ALLOWED_HOSTS.add("testserver")
    yield
    main.ALLOWED_HOSTS.discard("testserver")


@pytest.fixture(autouse=True)
def _rate_limiter_off_unless_marked(request):
    from scamshield.api.main import app
    limiter = app.state.rate_limiter
    enabled_before = limiter.enabled
    limiter.reset()
    limiter.enabled = request.node.get_closest_marker("rate_limit") is not None
    yield
    limiter.enabled = enabled_before
    limiter.reset()
