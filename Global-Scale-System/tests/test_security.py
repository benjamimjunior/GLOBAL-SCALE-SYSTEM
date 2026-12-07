import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "services"))

from gss.money import parse_amount_to_cents
from gss.security import (
    decode_token,
    issue_token,
    legacy_canonical,
    sha256_payload,
    sha256_text,
    verify_digest,
)
from gss.money import convert_cents
from gss.seed import ACCOUNTS, DEFAULT_RATES, region_of, peer_of


def test_canonical_hash_is_stable_and_detects_tampering():
    payload = {"amount": "25.00", "from_account": "EU-1001", "to_account": "AM-2001"}
    digest = sha256_payload(payload)
    assert verify_digest(payload, digest)
    assert not verify_digest({**payload, "amount": "25.01"}, digest)


def test_legacy_canonical_matches_the_documented_string():
    text = legacy_canonical("TX-1", "EU-1001", "AM-2001", 2500, "USD")
    assert text == "TX-1|EU-1001|AM-2001|2500|USD"
    assert len(sha256_text(text)) == 64


def test_jwt_is_validated_without_calling_an_issuer():
    token = issue_token("operador", "operator", "Operador de Mesa", "segredo-lab")
    claims = decode_token(token, "segredo-lab")
    assert claims["sub"] == "operador"
    assert claims["aud"] == "gss-nodes"
    try:
        decode_token(token, "outro-segredo")
        raised = False
    except Exception:
        raised = True
    assert raised


def test_money_parser_rejects_floats_and_extra_decimals():
    assert parse_amount_to_cents("25.00") == 2500
    assert parse_amount_to_cents("0.01") == 1
    for bad in ("25", "25.001", "-1.00", "0.00", 25, 25.0):
        try:
            parse_amount_to_cents(bad)
            assert False, bad
        except ValueError:
            pass


def test_topology_and_regions():
    assert len(ACCOUNTS) == 16
    assert region_of("AF-3001") == "AF" and region_of("AS-4002") == "AS"
    assert peer_of("node-eu-1") == "node-eu-2"


def test_fx_conversion_is_deterministic_and_round_trips_within_a_cent():
    cents, rate = convert_cents(5000, "EUR", "MZN", DEFAULT_RATES)
    assert cents == 347283 and rate.startswith("69.4565")
    assert convert_cents(5000, "EUR", "EUR", DEFAULT_RATES) == (5000, "1")
    back, _ = convert_cents(cents, "MZN", "EUR", DEFAULT_RATES)
    assert abs(back - 5000) <= 1


def test_replication_hmac_detects_tampering():
    from gss.security import hmac_payload, verify_hmac
    p = {"ops": [1, 2]}
    tag = hmac_payload(p, "secret")
    assert verify_hmac(p, tag, "secret") and not verify_hmac({"ops": [1]}, tag, "secret")
