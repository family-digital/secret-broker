"""sign and generate_secret: results without keys, and only what the policy allows."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from secret_broker.broker import BrokerError


def test_hmac_matches_and_holds_no_key(setup, values) -> None:
    result = setup.broker.sign("HMAC_KEY", "hmac-sha256", "payload")
    expected = hmac.new(values["HMAC_KEY"].encode(), b"payload", hashlib.sha256).hexdigest()
    assert result["signature"] == expected
    assert values["HMAC_KEY"] not in str(result)


def test_hmac_sha512_base64_output(setup, values) -> None:
    result = setup.broker.sign("HMAC_KEY", "hmac-sha512", "cGF5bG9hZA==", "base64", "base64")
    expected = hmac.new(values["HMAC_KEY"].encode(), b"payload", hashlib.sha512).digest()
    assert base64.b64decode(result["signature"]) == expected


def test_signing_with_an_algorithm_not_in_the_policy_is_refused(setup) -> None:
    with pytest.raises(BrokerError, match="may not sign with ed25519"):
        setup.broker.sign("HMAC_KEY", "ed25519", "x")
    with pytest.raises(BrokerError, match="may not sign"):
        setup.broker.sign("API_TOKEN", "hmac-sha256", "x")


@pytest.mark.parametrize("pem", [True, False])
def test_ed25519_signature_verifies(make_broker, pem) -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    stored = (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        if pem
        else base64.b64encode(key.private_bytes_raw()).decode()
    )
    setup = make_broker(secrets={"SIGNER": {"sign": ["ed25519"], "key_encoding": "base64"}})
    setup.store.values["SIGNER"] = stored
    result = setup.broker.sign("SIGNER", "ed25519", "release-1.2.3")
    public = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(result["public_key"]))
    public.verify(bytes.fromhex(result["signature"]), b"release-1.2.3")
    assert stored not in str(result)


def test_ml_dsa_65_signature_verifies(make_broker) -> None:
    key = mldsa.MLDSA65PrivateKey.generate()
    setup = make_broker(secrets={"PQ_SIGNER": {"sign": ["ml-dsa-65"], "key_encoding": "hex"}})
    setup.store.values["PQ_SIGNER"] = key.private_bytes_raw().hex()
    result = setup.broker.sign("PQ_SIGNER", "ml-dsa-65", "hello", output_encoding="base64")
    public = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(result["public_key"]))
    public.verify(base64.b64decode(result["signature"]), b"hello")
    assert len(base64.b64decode(result["signature"])) == 3309


def test_generate_secret_returns_only_the_name(setup) -> None:
    result = setup.broker.generate_secret("NEW_WEBHOOK_SECRET", length=32)
    stored = setup.store.values["NEW_WEBHOOK_SECRET"]
    assert result == {
        "name": "NEW_WEBHOOK_SECRET",
        "created": True,
        "store": "keychain",
        "bytes_of_randomness": 32,
        "alphabet": "base64url",
    }
    assert len(stored) == 43
    with pytest.raises(BrokerError, match="already has a value"):
        setup.broker.generate_secret("NEW_WEBHOOK_SECRET")
    assert setup.store.values["NEW_WEBHOOK_SECRET"] == stored


def test_generate_secret_needs_allow_generate(setup) -> None:
    setup.store.values.pop("API_TOKEN")
    with pytest.raises(BrokerError, match="does not let the broker generate"):
        setup.broker.generate_secret("API_TOKEN")
    with pytest.raises(BrokerError, match="no secret named"):
        setup.broker.generate_secret("UNDECLARED")
    assert "API_TOKEN" not in setup.store.values


def test_list_secrets_has_no_values(setup, values) -> None:
    setup.broker.http_request(
        "GET", setup.backend.url("/echo"), headers={"X-Api-Key": "{{secret:API_TOKEN}}"}
    )
    listing = setup.broker.list_secrets()
    names = [s["name"] for s in listing["secrets"]]
    assert names == ["API_TOKEN", "QUERY_KEY", "BODY_PASS", "HMAC_KEY", "NEW_WEBHOOK_SECRET"]
    assert listing["secrets"][0]["usage"]["calls"] == 1
    for value in values.values():
        assert value not in str(listing)
