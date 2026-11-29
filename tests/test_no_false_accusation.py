from src.core.bit_stream import bytes_to_bits
from src.core.rs_codec import encode_codeword_frame
from src.core.tardos import generate_tardos_codeword
from src.layers.l1_zerowidth import embed_l1, extract_l1
from src.layers.l2_whitespace import embed_l2, extract_l2
from src.layers.l3_synonyms import derive_l3_site_key, embed_l3, extract_l3
from src.tracing.scoring import evaluate_attribution

OWNER_KEY = "no-false-accusation-owner"
DOCUMENT_ID = "no-false-accusation-document"
SITE_KEY = derive_l3_site_key(OWNER_KEY, DOCUMENT_ID)
FULL_ENGLISH_DOCUMENT = """Quarterly reports describe network latency, packet delivery, server availability,
incident response, and audit evidence. Managers reviewed operational metrics with
engineers during planning meetings. Policies govern careful handling of private material,
approval records, and access logs. The organization maintains training schedules,
response drills, and regular reviews to support reliable operations."""


def make_registry(recipient_ids: list[str]) -> dict[str, dict[str, str]]:
    registry: dict[str, dict[str, str]] = {}
    for recipient_id in recipient_ids:
        codeword = generate_tardos_codeword(OWNER_KEY, DOCUMENT_ID, recipient_id)
        registry[recipient_id] = {
            "id": recipient_id,
            "name": recipient_id,
            "email": f"{recipient_id.lower()}@example.test",
            "codeword_bits": bytes_to_bits(codeword),
            "framed_bits": bytes_to_bits(encode_codeword_frame(codeword)),
        }
    return registry


def fingerprint_for(recipient_id: str) -> str:
    codeword = generate_tardos_codeword(OWNER_KEY, DOCUMENT_ID, recipient_id)
    frame_bits = bytes_to_bits(encode_codeword_frame(codeword))
    semantic_copy = embed_l3(FULL_ENGLISH_DOCUMENT, frame_bits, SITE_KEY)
    return embed_l1(embed_l2(semantic_copy, frame_bits), frame_bits)


def extract_text_layers(text: str) -> dict[str, str]:
    return {
        "L1": extract_l1(text),
        "L2": extract_l2(text),
        "L3": extract_l3(text, SITE_KEY),
        "L4": "",
    }


def test_full_length_unfingerprinted_document_is_inconclusive():
    registry = make_registry(["R1", "R2", "R3", "R4", "R5"])

    result = evaluate_attribution(extract_text_layers(FULL_ENGLISH_DOCUMENT), registry)

    assert result.verdict == "INCONCLUSIVE"
    assert result.leaker_id is None
    assert result.suspects == []


def test_unregistered_recipient_is_never_named():
    registry = make_registry(["R1", "R2", "R3", "R4", "R5"])

    result = evaluate_attribution(extract_text_layers(fingerprint_for("OUTSIDER")), registry)

    assert result.verdict == "INCONCLUSIVE"
    assert result.leaker_id is None
    assert result.suspects == []


def test_registered_recipient_is_the_only_suspect():
    registry = make_registry(["R1", "R2", "R3", "R4", "R5"])

    result = evaluate_attribution(extract_text_layers(fingerprint_for("R3")), registry)

    assert result.verdict == "IDENTIFIED"
    assert result.leaker_id == "R3"
    assert result.suspects == ["R3"]
