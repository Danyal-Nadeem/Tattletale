"""
Layer 3: Semantic Synonym Substitution Steganography.
Swaps contextually interchangeable words to embed fingerprint bits.
Survives zero-width stripping, whitespace normalization, manual retyping,
and Tesseract OCR text extraction from printed or photographed documents.
"""

import hashlib
import hmac
import re
from typing import Dict, List, Tuple

# Curated pair registry: (Word_for_0, Word_for_1)
SYNONYM_PAIRS = [
    ("begin", "start"),
    ("purchase", "buy"),
    ("utilize", "use"),
    ("essential", "vital"),
    ("enormous", "huge"),
    ("demonstrate", "show"),
    ("obtain", "get"),
    ("require", "need"),
    ("concept", "idea"),
    ("difficult", "hard"),
    ("rapid", "quick"),
    ("observe", "notice"),
    ("assist", "help"),
    ("complete", "finish"),
    ("accurate", "correct"),
    ("attempt", "try"),
    ("select", "choose"),
    ("frequently", "often"),
    ("construct", "build"),
    ("indicate", "signal"),
    ("sufficient", "enough"),
    ("objective", "goal"),
    ("method", "way"),
    ("portion", "part"),
    ("examine", "check"),
    ("alter", "change"),
    ("maintain", "keep"),
    ("terminate", "end"),
    ("possess", "have"),
    ("proceed", "continue"),
    ("inquire", "ask"),
    ("initial", "first"),
    ("entire", "whole"),
    ("crucial", "critical"),
    ("protect", "shield"),
    ("leaked", "disclosed"),
    # Connectives and discourse adverbs.
    ("however", "but"),
    ("therefore", "so"),
    ("thus", "hence"),
    ("additionally", "also"),
    ("furthermore", "moreover"),
    ("nevertheless", "nonetheless"),
    ("consequently", "accordingly"),
    ("although", "though"),
    ("afterwards", "afterward"),
    ("towards", "toward"),
    ("regarding", "concerning"),
    ("prior", "before"),
    ("subsequent", "later"),
    ("previously", "earlier"),
    ("within", "inside"),
    ("beneath", "under"),
    # Frequency, degree and manner adverbs.
    ("approximately", "about"),
    ("usually", "typically"),
    ("generally", "normally"),
    ("seldom", "rarely"),
    ("mainly", "primarily"),
    ("nearly", "almost"),
    ("particularly", "especially"),
    ("currently", "presently"),
    ("immediately", "promptly"),
    ("eventually", "ultimately"),
    ("extremely", "highly"),
    ("entirely", "completely"),
    ("rapidly", "quickly"),
    ("certainly", "definitely"),
    ("solely", "only"),
    # Quantifiers, determiners and modals.
    ("numerous", "many"),
    ("various", "several"),
    ("each", "every"),
    ("must", "shall"),
    # Verbs (base forms only; inflected forms are different tokens).
    ("commence", "initiate"),
    ("accomplish", "achieve"),
    ("create", "generate"),
    ("decide", "determine"),
    ("display", "exhibit"),
    ("ensure", "guarantee"),
    ("enable", "allow"),
    ("evaluate", "assess"),
    ("exceed", "surpass"),
    ("expand", "enlarge"),
    ("describe", "explain"),
    ("improve", "enhance"),
    ("increase", "raise"),
    ("inform", "notify"),
    ("locate", "find"),
    ("modify", "amend"),
    ("provide", "supply"),
    ("reduce", "decrease"),
    ("reside", "live"),
    ("reveal", "disclose"),
    ("strengthen", "reinforce"),
    ("suggest", "propose"),
    ("verify", "confirm"),
    ("seem", "appear"),
    ("remain", "stay"),
    ("happen", "occur"),
    ("stop", "cease"),
    ("gather", "collect"),
    ("manage", "handle"),
    ("depend", "rely"),
    ("emphasize", "highlight"),
    ("limit", "restrict"),
    ("transmit", "send"),
    ("vary", "differ"),
    ("respond", "reply"),
    ("assume", "suppose"),
    ("repair", "fix"),
    ("ignore", "disregard"),
    # Adjectives (paired so both members take the same indefinite article).
    ("additional", "extra"),
    ("apparent", "evident"),
    ("beneficial", "helpful"),
    ("brief", "short"),
    ("considerable", "substantial"),
    ("final", "last"),
    ("fundamental", "basic"),
    ("large", "big"),
    ("major", "main"),
    ("relevant", "pertinent"),
    ("reliable", "dependable"),
    ("similar", "comparable"),
    ("typical", "usual"),
    ("unusual", "uncommon"),
    ("wide", "broad"),
    ("comprehensive", "thorough"),
    ("conventional", "traditional"),
    ("defensive", "protective"),
    ("hidden", "concealed"),
    ("mandatory", "compulsory"),
    ("insufficient", "inadequate"),
    ("exact", "precise"),
    # Nouns.
    ("assistance", "aid"),
    ("guidance", "advice"),
    ("example", "instance"),
    ("investigation", "inquiry"),
    ("process", "procedure"),
    ("probable", "likely"),
    # Inflected verb forms. Each inflection is its own pair so the swap keeps
    # the grammar intact; forms that are also very common nouns are omitted.
    ("utilizing", "using"),
    ("obtaining", "getting"),
    ("demonstrating", "showing"),
    ("requiring", "needing"),
    ("beginning", "starting"),
    ("purchasing", "buying"),
    ("assisting", "helping"),
    ("attempting", "trying"),
    ("selecting", "choosing"),
    ("constructing", "building"),
    ("maintaining", "keeping"),
    ("continuing", "proceeding"),
    ("inquiring", "asking"),
    ("terminating", "ending"),
    ("examining", "checking"),
    ("altering", "changing"),
    ("protecting", "shielding"),
    ("observing", "noticing"),
    ("completing", "finishing"),
    ("required", "needed"),
    ("assisted", "helped"),
    ("attempted", "tried"),
    ("constructed", "built"),
    ("maintained", "kept"),
    ("terminated", "ended"),
    ("examined", "checked"),
    ("altered", "changed"),
    ("protected", "shielded"),
    ("observed", "noticed"),
    ("completed", "finished"),
    ("demonstrated", "showed"),
    ("obtained", "got"),
    ("verified", "confirmed"),
    ("enabled", "allowed"),
    ("created", "generated"),
    ("provided", "supplied"),
    ("demonstrates", "shows"),
    ("obtains", "gets"),
    ("begins", "starts"),
    ("assists", "helps"),
    ("selects", "chooses"),
    ("constructs", "builds"),
    ("maintains", "keeps"),
    ("inquires", "asks"),
    ("completes", "finishes"),
    ("guarantees", "ensures"),
    ("reveals", "discloses"),
    ("verifies", "confirms"),
    ("enables", "allows"),
    ("creates", "generates"),
]

# Build fast lookup tables
WORD_TO_PAIR_IDX: Dict[str, Tuple[int, str]] = {}
for idx, (w0, w1) in enumerate(SYNONYM_PAIRS):
    WORD_TO_PAIR_IDX[w0.lower()] = (idx, "0")
    WORD_TO_PAIR_IDX[w1.lower()] = (idx, "1")

SYNONYM_DICTIONARY = SYNONYM_PAIRS

L3_SITE_RATE = 0.9
L3_MLM_MIN_LOGPROB = -9.0
L3_MLM_MAX_DELTA = 4.0
L3_MODEL_NAME = "distilbert-base-uncased"

WORD_PATTERN = re.compile(r"\b[A-Za-z]+\b")
_TOKENIZER: object | None = None
_MODEL: object | None = None
_NATURALNESS_CACHE: Dict[str, bool] = {}

__all__ = [
    "derive_l3_site_key",
    "embed_l3",
    "extract_l3",
    "count_l3_capacity",
]


def match_case(template: str, replacement: str) -> str:
    """Matches the casing (title, upper, lower) of template word onto replacement."""
    if template.isupper():
        return replacement.upper()
    if template.istitle():
        return replacement.capitalize()
    return replacement.lower()


def derive_l3_site_key(owner_key: str, doc_id: str) -> bytes:
    """Derive the per-document key used to select L3 embedding sites."""
    return hmac.new(
        owner_key.encode(),
        f"l3-sites:{doc_id}".encode(),
        hashlib.sha256,
    ).digest()


def _canonical_word(word: str) -> str:
    normalized = re.sub(r"[^a-z]", "", word.lower())
    pair = WORD_TO_PAIR_IDX.get(normalized)
    return SYNONYM_PAIRS[pair[0]][0] if pair else normalized


def _context_key(previous: str, pair_index: int, following: str) -> str:
    return "|".join(
        (_canonical_word(previous), SYNONYM_PAIRS[pair_index][0], _canonical_word(following))
    )


def _candidate_sites(text: str) -> List[Tuple[re.Match[str], int, str]]:
    matches = list(WORD_PATTERN.finditer(text))
    candidates: List[Tuple[re.Match[str], int, str]] = []
    for position, match in enumerate(matches):
        pair = WORD_TO_PAIR_IDX.get(match.group().lower())
        if pair is None:
            continue
        previous = matches[position - 1].group() if position else ""
        following = matches[position + 1].group() if position + 1 < len(matches) else ""
        candidates.append((match, pair[0], _context_key(previous, pair[0], following)))
    return candidates


def _passes_site_gate(site_key: bytes, context_key: str) -> bool:
    value = int.from_bytes(
        hmac.new(site_key, context_key.encode(), hashlib.sha256).digest()[:4],
        "big",
    )
    return value / 2**32 < L3_SITE_RATE


def _get_model() -> Tuple[object, object, object]:
    global _MODEL, _TOKENIZER
    if _MODEL is not None and _TOKENIZER is not None:
        return _TOKENIZER, _MODEL, __import__("torch")

    try:
        import torch
        from transformers import AutoModelForMaskedLM, AutoTokenizer

        tokenizer = AutoTokenizer.from_pretrained(L3_MODEL_NAME)
        model = AutoModelForMaskedLM.from_pretrained(L3_MODEL_NAME).to("cpu")
        model.eval()
    except Exception as exc:
        raise RuntimeError(
            f"Layer 3 requires the {L3_MODEL_NAME!r} masked-LM model. "
            "Install torch and transformers, then make the model available locally "
            "or permit its initial download."
        ) from exc

    _TOKENIZER = tokenizer
    _MODEL = model
    return tokenizer, model, torch


def _canonicalize_synonyms(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        pair = WORD_TO_PAIR_IDX.get(match.group().lower())
        return SYNONYM_PAIRS[pair[0]][0] if pair else match.group()

    return WORD_PATTERN.sub(replace, text)


def _model_context(text: str, match: re.Match[str]) -> Tuple[str, int, int]:
    start = max(0, match.start() - 200)
    end = min(len(text), match.end() + 200)
    while start and text[start - 1].isalpha():
        start -= 1
    while end < len(text) and text[end].isalpha():
        end += 1

    left = _canonicalize_synonyms(text[start:match.start()])
    right = _canonicalize_synonyms(text[match.end():end])
    return left + match.group() + right, len(left), len(left) + len(match.group())


def _variant_log_probability(
    context: str,
    word_start: int,
    word_end: int,
    variant: str,
) -> float:
    tokenizer, model, torch = _get_model()
    target_ids = tokenizer(variant, add_special_tokens=False)["input_ids"]
    if not target_ids:
        return float("-inf")

    mask_token = tokenizer.mask_token
    if mask_token is None or tokenizer.mask_token_id is None:
        raise RuntimeError(f"Layer 3 model {L3_MODEL_NAME!r} has no mask token.")

    masked_context = (
        context[:word_start]
        + " ".join([mask_token] * len(target_ids))
        + context[word_end:]
    )
    encoded = tokenizer(
        masked_context,
        return_tensors="pt",
        truncation=True,
        max_length=512,
    )
    mask_positions = (encoded["input_ids"][0] == tokenizer.mask_token_id).nonzero().flatten()
    if len(mask_positions) != len(target_ids):
        return float("-inf")

    with torch.no_grad():
        logits = model(**encoded).logits[0]
        log_probabilities = torch.log_softmax(logits[mask_positions], dim=-1)
    return float(
        log_probabilities[
            torch.arange(len(target_ids)),
            target_ids,
        ].mean().item()
    )


def _passes_naturalness_gate(
    text: str,
    match: re.Match[str],
    pair_index: int,
    context_key: str,
) -> bool:
    if context_key in _NATURALNESS_CACHE:
        return _NATURALNESS_CACHE[context_key]

    context, word_start, word_end = _model_context(text, match)
    first, second = SYNONYM_PAIRS[pair_index]
    first_score = _variant_log_probability(context, word_start, word_end, first)
    second_score = _variant_log_probability(context, word_start, word_end, second)
    accepted = (
        first_score >= L3_MLM_MIN_LOGPROB
        and second_score >= L3_MLM_MIN_LOGPROB
        and abs(first_score - second_score) <= L3_MLM_MAX_DELTA
    )
    _NATURALNESS_CACHE[context_key] = accepted
    return accepted


def _accepted_sites(text: str, site_key: bytes) -> List[Tuple[re.Match[str], int]]:
    accepted: List[Tuple[re.Match[str], int]] = []
    for match, pair_index, context_key in _candidate_sites(text):
        if _passes_site_gate(site_key, context_key) and _passes_naturalness_gate(
            text,
            match,
            pair_index,
            context_key,
        ):
            accepted.append((match, pair_index))
    return accepted


def embed_l3(text: str, bitstring: str, site_key: bytes) -> str:
    """Embed cyclic bits by swapping only keyed, natural synonym sites."""
    if not bitstring:
        return text
    if set(bitstring) - {"0", "1"}:
        raise ValueError("L3 bitstring must contain only '0' and '1'.")
    if not text:
        return text

    replacements = {
        match.start(): (SYNONYM_PAIRS[pair_index][0 if bitstring[index % len(bitstring)] == "0" else 1])
        for index, (match, pair_index) in enumerate(_accepted_sites(text, site_key))
    }

    def replace(match: re.Match[str]) -> str:
        replacement = replacements.get(match.start())
        return match_case(match.group(), replacement) if replacement else match.group()

    return WORD_PATTERN.sub(replace, text)


def extract_l3(text: str, site_key: bytes) -> str:
    """Extract bits from the keyed, natural synonym sites in *text*."""
    if not text:
        return ""
    return "".join(
        WORD_TO_PAIR_IDX[match.group().lower()][1]
        for match, _ in _accepted_sites(text, site_key)
    )


def count_l3_capacity(text: str, site_key: bytes) -> int:
    """Return the number of keyed, natural sites available in *text*."""
    if not text:
        return 0
    return len(_accepted_sites(text, site_key))
