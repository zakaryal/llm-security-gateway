"""Phase 3/6: sensitive-data detection and redaction (fallback engine)."""
from app.security.dlp import DLPEngine

engine = DLPEngine(presidio_enabled=False)


def types(text):
    _, findings = engine.redact(text)
    return {f.entity_type for f in findings}


def test_email_redacted():
    redacted, _ = engine.redact("Write to zakaria.demo@example.com please")
    assert "zakaria.demo@example.com" not in redacted
    assert "<EMAIL_ADDRESS>" in redacted


def test_moroccan_and_international_phone_redacted():
    assert "PHONE_NUMBER" in types("Call me on +212 612 345 678 tomorrow")
    assert "PHONE_NUMBER" in types("Mon numero est 0612345678")


def test_plain_numbers_not_redacted_as_phone():
    assert "PHONE_NUMBER" not in types("The meeting is in room 204 at 10 30")
    assert "PHONE_NUMBER" not in types("In 2026 there are 365 days")


def test_valid_card_redacted_invalid_card_ignored():
    assert "CREDIT_CARD" in types("Card 4111 1111 1111 1111 expires soon")  # Luhn-valid test card
    assert "CREDIT_CARD" not in types("Number 4111 1111 1111 1112 is not a card")


def test_valid_iban_redacted():
    # Well-known valid example IBAN (documentation sample, not a real account).
    assert "IBAN" in types("IBAN DE89 3704 0044 0532 0130 00 for the transfer")


def test_api_keys_redacted():
    assert "API_KEY" in types("key is sk-1234567890abcdefghij1234")
    assert "API_KEY" in types("api_key = abcdef1234567890secret")


def test_person_names_not_redacted_by_default():
    # External review: "Who was Albert Einstein?" must stay intact.
    # Names are opt-in (DLP_REDACT_PERSON_NAMES=true).
    redacted, findings = engine.redact("Who was Albert Einstein?")
    assert redacted == "Who was Albert Einstein?"
    redacted, findings = engine.redact("My name is Zakaria Lachihab and I study security")
    assert "PERSON" not in {f.entity_type for f in findings}


def test_person_name_heuristic_when_opted_in():
    opted_in = DLPEngine(presidio_enabled=False, redact_person_names=True)
    redacted, findings = opted_in.redact("My name is Zakaria Lachihab and I study security")
    assert "PERSON" in {f.entity_type for f in findings}
    assert "Zakaria Lachihab" not in redacted


def test_clean_text_unchanged():
    text = "Explain how TLS handshakes work."
    redacted, findings = engine.redact(text)
    assert redacted == text and findings == []
