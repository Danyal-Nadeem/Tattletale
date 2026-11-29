"""
Collusion Attack Simulator: Simulates two or more malicious recipients comparing copies
and combining fragments to evade attribution or frame a third party.
"""

import re

# A word unit is a run of non-space characters plus the whitespace that follows it. Zero-width
# symbols sit after a space, so they travel with the *next* word; joining all units of a text
# reproduces it exactly. Leading whitespace becomes a unit of its own.
_WORD_UNITS = re.compile(r"\S+\s*|\s+")

# A sentence ends at '.', '!' or '?' and the whitespace (spaces, NBSP, newlines) after it;
# zero-width symbols embedded in that whitespace are kept with the sentence they follow.
_SENTENCES = re.compile(r".*?[.!?](?:\s|[\u200b-\u200d\u2060\ufeff])*|.+?\Z", re.DOTALL)


def _interleave(units_a: list[str], units_b: list[str]) -> str:
    """Even-indexed units from A, odd-indexed from B; a unit missing from one copy comes from the other."""
    combined = []
    for i in range(max(len(units_a), len(units_b))):
        primary, fallback = (units_a, units_b) if i % 2 == 0 else (units_b, units_a)
        combined.append(primary[i] if i < len(primary) else fallback[i])
    return "".join(combined)


def collusion_attack(text_a: str, text_b: str, mode: str = "alternate_paragraphs") -> str:
    """
    Simulates collusion between recipient A and recipient B.

    Modes:
      - 'alternate_paragraphs': Takes alternating paragraphs from A and B.
      - 'alternate_sentences': Takes alternating sentences (each with its trailing whitespace).
      - 'halves': Word-aligned splice, first half of A's words then second half of B's words.
    """
    if mode == "alternate_paragraphs":
        paras_a = text_a.split("\n\n")
        paras_b = text_b.split("\n\n")
        combined = []
        max_len = max(len(paras_a), len(paras_b))
        for i in range(max_len):
            if i % 2 == 0 and i < len(paras_a):
                combined.append(paras_a[i])
            elif i < len(paras_b):
                combined.append(paras_b[i])
            elif i < len(paras_a):
                combined.append(paras_a[i])
        return "\n\n".join(combined)

    elif mode == "halves":
        units_a = _WORD_UNITS.findall(text_a)
        units_b = _WORD_UNITS.findall(text_b)
        return "".join(units_a[: len(units_a) // 2] + units_b[len(units_b) // 2:])

    else:
        # Default alternate sentences
        return _interleave(_SENTENCES.findall(text_a), _SENTENCES.findall(text_b))
