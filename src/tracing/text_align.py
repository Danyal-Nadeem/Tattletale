"""
Non-blind text alignment: locate a leaked excerpt inside the owner's original document.

The owner holds the original, so the owner can tell where a leaked excerpt sits and hence
which codeword bit each recovered carrier should hold. That removes the cyclic ambiguity of
blind matching (an excerpt may start at any bit of the repeating frame, so a short stream
matches *some* shift of *every* recipient). The comparison becomes one hypothesis per
recipient: "this stream is my copy's bits starting at offset k".

Pipeline geometry this module relies on (``src/web/app.py`` and ``eval/benchmark.py``)::

    original -> embed_l3 -> embed_l2 -> embed_l1

* L3: the n-th keyed, natural synonym site carries bit ``n`` of the cycled bitstring.
* L2: the n-th space (in non-blank multi-word lines) carries bit ``n`` of the cycled frame;
  a ``1`` turns it into a non-breaking space.
* L1: the k-th *regular* space (non-breaking spaces are not split on) is followed by symbol
  ``k mod (frame_symbols + 1)``: ``frame_bits/2`` two-bit symbols plus a delimiter that
  ``extract_l1`` drops. The count of regular spaces before the excerpt therefore depends on
  the recipient's own L2 bits, so L1 offsets are per recipient.

Trust model. The offset is computed from the *text* only, never from the extracted bits, so
phase-locking cannot be steered by the evidence it is meant to test. An alignment that is
ambiguous (the excerpt occurs more than once) or weak is refused and the caller must use the
blind cyclic path.

Capacity floor. Phase-locking sharpens evidence but cannot manufacture it: the chance gate
needs a Bonferroni-corrected p of at most ``MAX_CHANCE_P_VALUE`` and k perfectly matching
bits give ``2**-k * recipients``. See ``similarity.min_bits_for_chance_gate``: 12 bits for 4
recipients, 15 for 20, 17 for 100 (one fused layer, no bit errors). An excerpt carrying fewer
usable L3 sites than that can never be IDENTIFIED, and the system correctly says INCONCLUSIVE.
"""

from __future__ import annotations

import re
from bisect import bisect_right, bisect_left
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from src.config import ZW_DELIMITER, ZW_REVERSE_MAPPING
from src.layers.l3_synonyms import SYNONYM_PAIRS, WORD_TO_PAIR_IDX, _accepted_sites

MIN_ALIGN_TOKENS = 4        # shorter excerpts cannot be located reliably
MIN_FUZZY_MATCHED = 6       # tokens that must agree for a non-exact alignment
MIN_FUZZY_QUALITY = 0.4     # share of the excerpt's tokens that must agree
MIN_FUZZY_BLOCK = 3         # longest run of consecutive agreeing tokens

_TOKEN = re.compile(r"[^\W_]+")
_INVISIBLE = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad")
)
_UNICODE_SPACES = {ord(ch): " " for ch in "\u00a0\u2007\u202f\u2009\u200a\u2002\u2003"}

PhaseOffsets = Dict[str, Union[int, Dict[str, int]]]


def sanitize(text: str) -> str:
    """Drop zero-width code points and map NBSP-like spaces to ' ' (what a leaker's cleanup does)."""
    return text.translate({**_INVISIBLE, **_UNICODE_SPACES})


def normalize_text(text: str) -> str:
    """Search-form of *text*: sanitised, whitespace collapsed, casefolded."""
    return " ".join(sanitize(text).split()).casefold()


def _canonical(token: str) -> str:
    folded = token.casefold()
    pair = WORD_TO_PAIR_IDX.get(folded)
    return SYNONYM_PAIRS[pair[0]][0] if pair else folded


def _tokenize(text: str) -> List[Tuple[int, str]]:
    """(start offset, canonical token): synonym variants collapse to their pair's first member."""
    return [(m.start(), _canonical(m.group())) for m in _TOKEN.finditer(text)]


def _l2_carrier_positions(text: str) -> List[int]:
    """Character offsets of the spaces ``embed_l2`` modulates (non-blank lines with a space)."""
    positions: List[int] = []
    cursor = 0
    for line in text.split("\n"):
        if line.strip() and " " in line:
            positions.extend(cursor + i for i, ch in enumerate(line) if ch == " ")
        cursor += len(line) + 1
    return positions


@dataclass(frozen=True)
class TextAlignment:
    """Where a leaked excerpt sits in the original, in each text layer's carrier units."""

    found: bool
    reason: str
    quality: float = 0.0              # share of excerpt tokens that agree with the original
    matched_tokens: int = 0
    excerpt_tokens: int = 0
    exact: bool = False
    start_token: int = -1             # original token aligned with the excerpt's first token
    spaces_before: int = 0            # every ' ' in the original before that token
    l2_carriers_before: int = 0       # L2 carriers before it, net of leading spaces in the leak
    l3_sites_before: Optional[int] = None   # None when the excerpt holds no genuine L3 site
    l3_drop_leading: int = 0          # edge sites of the leak that are not original sites
    l3_drop_trailing: int = 0
    first_zero_width: str = ""        # "", "symbol" or "delimiter": what the leak starts with

    def summary(self) -> Dict[str, Any]:
        """JSON-safe description for API responses and audit logs."""
        return {
            "found": self.found,
            "reason": self.reason,
            "quality": round(self.quality, 3),
            "matched_tokens": self.matched_tokens,
            "excerpt_tokens": self.excerpt_tokens,
            "exact": self.exact,
        }

    def trim_l3(self, bits: str) -> str:
        """The leak's L3 bits minus spurious edge sites, so bit 0 sits at ``l3_sites_before``."""
        return bits[self.l3_drop_leading:len(bits) - self.l3_drop_trailing]


def _no_alignment(reason: str, excerpt_tokens: int = 0, matched: int = 0, quality: float = 0.0) -> TextAlignment:
    return TextAlignment(False, reason, quality, matched, excerpt_tokens)


def align_excerpt(original: str, leaked: str, site_key: bytes) -> TextAlignment:
    """
    Locate *leaked* inside *original* and count the carriers that precede it.

    An exact (canonicalised) token match must be unique. Otherwise the best
    ``difflib.SequenceMatcher`` alignment over canonical tokens is used if it is strong
    enough. ``found`` is False, with a reason, when no trustworthy alignment exists.
    """
    orig = _tokenize(original)
    clean = sanitize(leaked)
    leak = _tokenize(clean)
    orig_c = [tok for _, tok in orig]
    leak_c = [tok for _, tok in leak]
    n, m = len(orig_c), len(leak_c)

    if m < MIN_ALIGN_TOKENS:
        return _no_alignment(f"excerpt has {m} words; at least {MIN_ALIGN_TOKENS} are needed to locate it", m)
    if n < m:
        return _no_alignment("excerpt is longer than the original document", m)

    hits = [i for i in range(n - m + 1) if orig_c[i] == leak_c[0] and orig_c[i:i + m] == leak_c]
    if len(hits) > 1:
        return _no_alignment(f"excerpt occurs {len(hits)} times in the original; its position is ambiguous", m, m, 1.0)
    if hits:
        blocks = [(hits[0], 0, m)]
        matched, quality, exact = m, 1.0, True
    else:
        blocks = [
            (b.a, b.b, b.size)
            for b in SequenceMatcher(None, orig_c, leak_c, autojunk=False).get_matching_blocks()
            if b.size
        ]
        matched = sum(size for _, _, size in blocks)
        quality = matched / m
        longest = max((size for _, _, size in blocks), default=0)
        if matched < MIN_FUZZY_MATCHED or quality < MIN_FUZZY_QUALITY or longest < MIN_FUZZY_BLOCK:
            return _no_alignment(
                f"no trustworthy alignment: {matched}/{m} words agree with the original "
                f"(need >= {MIN_FUZZY_QUALITY:.0%}, a run of {MIN_FUZZY_BLOCK}+)",
                m, matched, quality,
            )
        exact = False

    block_starts = [b for _, b, _ in blocks]

    def original_token(j: int) -> int:
        """Original token index for excerpt token j, extrapolated along the nearest block."""
        a, b, _ = blocks[max(bisect_right(block_starts, j) - 1, 0)]
        return min(max(a + j - b, 0), n - 1)

    start = original_token(0)
    start_char = orig[start][0]

    space_positions = [i for i, ch in enumerate(original) if ch == " "]
    l2_positions = _l2_carrier_positions(original)
    leading_carriers = 0
    first_zero_width = ""
    for ch in leaked:
        if ch.isalnum():
            break
        if ch in (" ", "\u00a0"):
            leading_carriers += 1
        elif not first_zero_width and ch in ZW_REVERSE_MAPPING:
            first_zero_width = "symbol"
        elif not first_zero_width and ch == ZW_DELIMITER:
            first_zero_width = "delimiter"

    l3_before: Optional[int] = None
    l3_lead = l3_tail = 0
    excerpt_sites = _accepted_sites(clean, site_key)
    if excerpt_sites:
        leak_token_of = {pos: j for j, (pos, _) in enumerate(leak)}
        orig_token_of = {pos: i for i, (pos, _) in enumerate(orig)}
        original_sites = sorted(
            orig_token_of[match.start()]
            for match, _ in _accepted_sites(original, site_key)
            if match.start() in orig_token_of
        )
        site_set = set(original_sites)
        mapped = [original_token(leak_token_of.get(match.start(), 0)) for match, _ in excerpt_sites]
        # An excerpt keeps context only inside itself, so a site at its very edge can pass the
        # site gate there although the original (with the neighbouring word) rejects it. Such
        # edge bits do not belong to the codeword stream and are dropped, not compared.
        genuine = [i in site_set for i in mapped]
        if any(genuine):
            l3_lead = genuine.index(True)
            l3_tail = genuine[::-1].index(True)
            l3_before = bisect_left(original_sites, mapped[l3_lead])

    return TextAlignment(
        found=True,
        reason="exact unique match" if exact else f"best-effort alignment, {matched}/{m} words agree",
        quality=quality,
        matched_tokens=matched,
        excerpt_tokens=m,
        exact=exact,
        start_token=start,
        spaces_before=bisect_left(space_positions, start_char),
        l2_carriers_before=max(bisect_left(l2_positions, start_char) - leading_carriers, 0),
        l3_sites_before=l3_before,
        l3_drop_leading=l3_lead,
        l3_drop_trailing=l3_tail,
        first_zero_width=first_zero_width,
    )


def _l1_bit_offset(alignment: TextAlignment, frame_bits: str) -> int:
    """Frame position of the first bit ``extract_l1`` returns for this excerpt and recipient."""
    if alignment.first_zero_width == "delimiter":
        return 0
    carriers = alignment.l2_carriers_before
    nbsp = (carriers // len(frame_bits)) * frame_bits.count("1") + frame_bits[: carriers % len(frame_bits)].count("1")
    regular_spaces = alignment.spaces_before - nbsp
    symbols = len(frame_bits) // 2
    slot = (regular_spaces - 1 if alignment.first_zero_width == "symbol" else regular_spaces) % (symbols + 1)
    return 0 if slot == symbols else 2 * slot


def phase_offsets(
    alignment: TextAlignment,
    recipient_registry: Mapping[str, Mapping[str, Any]],
    layers: Sequence[str] = ("L1", "L2", "L3"),
) -> PhaseOffsets:
    """
    Per-layer phase offsets for ``evaluate_attribution``: ``{layer: offset}`` when every
    recipient shares it (L2, L3), ``{layer: {recipient_id: offset}}`` when it depends on the
    recipient (L1). Empty when there is no alignment or the leak's carriers are not
    comparable. Pass only the layers whose carrier geometry survived the leak's medium: PDF
    and OCR text keep words but not the source whitespace, so they support L3 alone.
    """
    if not alignment.found:
        return {}
    offsets: PhaseOffsets = {}
    if "L2" in layers:
        offsets["L2"] = alignment.l2_carriers_before
    if "L3" in layers and alignment.l3_sites_before is not None:
        offsets["L3"] = alignment.l3_sites_before
    if "L1" in layers and all(r.get("framed_bits") for r in recipient_registry.values()):
        offsets["L1"] = {
            r_id: _l1_bit_offset(alignment, r["framed_bits"]) for r_id, r in recipient_registry.items()
        }
    return offsets


def lock_text_layers(
    original: str,
    leaked: str,
    layer_extractions: Dict[str, str],
    recipient_registry: Mapping[str, Mapping[str, Any]],
    site_key: bytes,
    layers: Sequence[str] = ("L1", "L2", "L3"),
) -> Tuple[PhaseOffsets, TextAlignment]:
    """
    One call for the product path: align *leaked* to *original*, derive offsets for the
    requested *layers*, and (in place) trim ``layer_extractions["L3"]`` of spurious edge sites
    when L3 is locked. ``({}, alignment)`` means "match blind"; ``alignment.reason`` says why.
    """
    alignment = align_excerpt(original, leaked, site_key)
    offsets = phase_offsets(alignment, recipient_registry, layers)
    if "L3" in offsets:
        layer_extractions["L3"] = alignment.trim_l3(layer_extractions["L3"])
    return offsets, alignment
