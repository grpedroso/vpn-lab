"""Client argument checks that run before any device is touched."""

from client import route_covering


def test_route_covering_the_server_is_found():
    assert route_covering(["172.30.0.100/32", "172.30.0.0/24"], "172.30.0.10") == "172.30.0.0/24"


def test_routes_away_from_the_server_are_fine():
    assert route_covering(["172.30.0.100/32"], "172.30.0.10") is None
    assert route_covering([], "172.30.0.10") is None
