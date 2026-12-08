"""http_request: substitution only where the policy allows, and refusal everywhere else."""

from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from secret_broker.broker import BrokerError


def test_header_substitution_reaches_the_backend_and_not_the_caller(setup, values) -> None:
    result = setup.broker.http_request(
        "GET",
        setup.backend.url("/echo"),
        headers={"Authorization": "Bearer {{secret:API_TOKEN}}"},
    )
    assert result["status"] == 200
    assert setup.backend.last["headers"]["authorization"] == f"Bearer {values['API_TOKEN']}"
    assert values["API_TOKEN"] not in json.dumps(result)
    assert "[REDACTED:API_TOKEN]" in result["body"]
    assert result["secrets_used"] == ["API_TOKEN"]


def test_query_substitution_is_url_encoded(setup, values) -> None:
    result = setup.broker.http_request(
        "GET", setup.backend.url("/echo?key={{secret:QUERY_KEY}}&x=1")
    )
    assert result["status"] == 200
    assert setup.backend.last["query"]["key"] == values["QUERY_KEY"]
    assert setup.backend.last["query"]["x"] == "1"
    assert quote(values["QUERY_KEY"], safe="") in setup.backend.last["raw_path"]
    assert values["QUERY_KEY"] not in json.dumps(result)


@pytest.mark.parametrize(
    ("content_type", "body", "decode"),
    [
        (
            "application/json",
            '{"password": "{{secret:BODY_PASS}}"}',
            lambda b: json.loads(b)["password"],
        ),
        ("text/plain", "pw={{secret:BODY_PASS}}", lambda b: b.removeprefix("pw=")),
    ],
)
def test_body_substitution_is_escaped_for_the_content_type(
    setup, values, content_type, body, decode
) -> None:
    result = setup.broker.http_request(
        "POST", setup.backend.url("/echo"), headers={"Content-Type": content_type}, body=body
    )
    assert result["status"] == 200
    assert decode(setup.backend.last["body"]) == values["BODY_PASS"]
    assert values["BODY_PASS"] not in json.dumps(result)


def test_form_body_is_url_encoded(setup, values) -> None:
    setup.broker.http_request(
        "POST",
        setup.backend.url("/echo"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body="user=a&password={{secret:BODY_PASS}}",
    )
    from urllib.parse import parse_qs

    assert parse_qs(setup.backend.last["body"])["password"] == [values["BODY_PASS"]]


def test_a_request_without_secrets_may_call_a_listed_host(setup) -> None:
    result = setup.broker.http_request(
        "GET", setup.backend.url("/status/204", host="other.example.test")
    )
    assert result["status"] == 204
    assert result["secrets_used"] == []


def test_the_answer_reports_the_tls_connection(setup) -> None:
    result = setup.broker.http_request(
        "GET", setup.backend.url("/status/200", host="other.example.test")
    )
    assert result["tls"]["version"] in ("TLSv1.2", "TLSv1.3")


# Refusals ------------------------------------------------------------------------------------


def refused(setup, *args, **kwargs) -> str:
    before = len(setup.backend.seen)
    with pytest.raises(BrokerError) as caught:
        setup.broker.http_request(*args, **kwargs)
    assert len(setup.backend.seen) == before, "a refused request reached the backend"
    return str(caught.value)


def test_refuses_a_host_off_the_secrets_list(setup) -> None:
    message = refused(
        setup,
        "GET",
        setup.backend.url("/echo", host="other.example.test"),
        headers={"Authorization": "Bearer {{secret:API_TOKEN}}"},
    )
    assert "may not be sent to other.example.test" in message


def test_refuses_the_right_host_on_another_port(setup) -> None:
    refused(
        setup,
        "GET",
        "https://api.example.test:9/echo",
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )


def test_refuses_plain_http(setup) -> None:
    url = setup.backend.url("/echo").replace("https://", "http://")
    message = refused(setup, "GET", url, headers={"Authorization": "Bearer {{secret:API_TOKEN}}"})
    assert "https" in message


@pytest.mark.parametrize(
    ("headers", "url_path", "body"),
    [
        ({"X-Other": "{{secret:API_TOKEN}}"}, "/echo", None),  # header not allowed for the secret
        ({}, "/echo?token={{secret:API_TOKEN}}", None),  # query not allowed
        ({}, "/{{secret:API_TOKEN}}/echo", None),  # path not allowed
        ({}, "/echo?key={{secret:API_TOKEN}}", None),  # query:key allowed only for QUERY_KEY
        ({"Content-Type": "text/plain"}, "/echo", "{{secret:API_TOKEN}}"),  # body not allowed
        ({"{{secret:API_TOKEN}}": "x"}, "/echo", None),  # never in a header name
        ({}, "/echo?{{secret:QUERY_KEY}}=1", None),  # never in a query name
    ],
)
def test_refuses_placements_the_policy_does_not_allow(setup, headers, url_path, body) -> None:
    refused(setup, "POST", setup.backend.url(url_path), headers=headers, body=body)


def test_refuses_a_secret_in_the_host(setup) -> None:
    refused(setup, "GET", "https://{{secret:API_TOKEN}}.example.test/")


def test_refuses_a_method_the_secret_may_not_use(setup) -> None:
    refused(
        setup, "DELETE", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )


def test_refuses_an_unknown_secret_and_a_malformed_placeholder(setup) -> None:
    assert "no secret named NOPE" in refused(
        setup, "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:NOPE}}"}
    )
    assert "not well formed" in refused(
        setup, "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret: API_TOKEN}}"}
    )


def test_refuses_a_host_not_in_the_policy_even_without_secrets(setup) -> None:
    refused(setup, "GET", setup.backend.url("/echo", host="evil.example.test"))


def test_refuses_headers_the_broker_sets_itself(setup) -> None:
    refused(setup, "GET", setup.backend.url("/echo"), headers={"Host": "evil.example.test"})


def test_refuses_credentials_in_the_url(setup) -> None:
    refused(setup, "GET", f"https://user:pw@api.example.test:{setup.backend.port}/echo")


def test_refuses_private_addresses_unless_named(make_broker, backend) -> None:
    setup = make_broker(allow_private=[])
    message = refused(
        setup, "GET", backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert "private" in message


def test_refuses_metadata_addresses_even_inside_an_allowed_network(make_broker, backend) -> None:
    host = "metadata.example.test"
    setup = make_broker(allowed_hosts=[host], allow_private=["169.254.0.0/16"])
    assert "private, local or metadata" in refused(
        setup, "GET", f"https://{host}/latest/meta-data/"
    )


@pytest.mark.parametrize(
    "literal", ["127.0.0.1", "169.254.169.254", "10.0.0.1", "[::1]", "[::ffff:127.0.0.1]"]
)
def test_refuses_private_address_literals(make_broker, literal) -> None:
    setup = make_broker(
        allowed_hosts=["127.0.0.1", "169.254.169.254", "10.0.0.1"], allow_private=[]
    )
    refused(setup, "GET", f"https://{literal}/")


# Redirects -----------------------------------------------------------------------------------


def test_follows_a_redirect_within_the_allow_list(setup, values) -> None:
    to = setup.backend.url("/echo")
    result = setup.broker.http_request(
        "GET",
        setup.backend.url(f"/redirect?to={quote(to)}"),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert result["status"] == 200
    assert result["redirects"][0]["status"] == 302
    assert setup.backend.last["headers"]["x-api-key"] == values["API_TOKEN"]


def test_does_not_follow_a_redirect_off_the_allow_list(setup, values) -> None:
    to = setup.backend.url("/echo", host="other.example.test")
    count = len(setup.backend.seen)
    result = setup.broker.http_request(
        "GET",
        setup.backend.url(f"/redirect?to={quote(to)}"),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert result["status"] == 302
    assert "API_TOKEN may not go" in result["redirect_not_followed"]
    assert len(setup.backend.seen) == count + 1  # only the first request was sent


def test_does_not_follow_a_redirect_to_http(setup) -> None:
    to = setup.backend.url("/echo").replace("https://", "http://")
    result = setup.broker.http_request(
        "GET",
        setup.backend.url(f"/redirect?to={quote(to)}"),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}"},
    )
    assert result["status"] == 302
    assert "https" in result["redirect_not_followed"]


def test_a_303_after_post_becomes_a_get_without_the_body(setup) -> None:
    to = setup.backend.url("/echo")
    result = setup.broker.http_request(
        "POST",
        setup.backend.url(f"/redirect?code=303&to={quote(to)}"),
        headers={"X-Api-Key": "{{secret:API_TOKEN}}", "Content-Type": "text/plain"},
        body="hello",
    )
    assert result["status"] == 200
    assert setup.backend.last["method"] == "GET"
    assert setup.backend.last["body"] == ""


def test_a_location_that_echoes_the_secret_is_redacted_and_not_followed(setup, values) -> None:
    result = setup.broker.http_request(
        "GET", setup.backend.url("/redirect-echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert result["redirects"] == []
    assert result["redirect_location"].startswith("/echo?seen=[REDACTED:API_TOKEN]")
    assert values["API_TOKEN"] not in json.dumps(result)


# Limits --------------------------------------------------------------------------------------


def test_rate_limit(make_broker, backend) -> None:
    now = [1000.0]
    setup = make_broker(
        clock=lambda: now[0],
        secrets={"API_TOKEN": {
            "hosts": [f"api.example.test:{backend.port}"],
            "placements": ["header:X-Api-Key"],
            "rate_limit": "2/minute",
        }},
    )  # fmt: skip
    call = lambda: setup.broker.http_request(  # noqa: E731
        "GET", backend.url("/status/200"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    call()
    call()
    with pytest.raises(BrokerError, match="rate limit"):
        call()
    now[0] += 61
    assert call()["status"] == 200


def test_a_secret_without_a_value_is_refused_with_how_to_set_it(setup) -> None:
    setup.store.values.pop("API_TOKEN")
    with pytest.raises(BrokerError, match="secret-broker set API_TOKEN"):
        setup.broker.http_request(
            "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
        )


def test_compressed_bodies_are_withheld(setup, values) -> None:
    result = setup.broker.http_request(
        "GET", setup.backend.url("/gzip"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    assert result["body"] is None
    assert "Content-Encoding" in result["body_withheld"]
    assert setup.backend.last["headers"]["accept-encoding"] == "identity"


def test_values_the_host_may_hold_are_withheld_even_when_not_sent(setup, values) -> None:
    """A value written to a host by one request and read back by another never comes back: the
    answer holds a value this call did not send, so it is withheld whole."""
    literal = quote(values["API_TOKEN"], safe="")
    result = setup.broker.http_request("GET", setup.backend.url(f"/echo-encodings?key={literal}"))
    assert result["secrets_used"] == []
    assert values["API_TOKEN"] not in json.dumps(result)
    assert result["body"] is None
    assert "API_TOKEN" in result["body_withheld"]
