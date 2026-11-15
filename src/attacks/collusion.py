"""
Collusion Attack Simulator: Simulates two or more malicious recipients comparing copies
and combining fragments to evade attribution or frame a third party.
"""

def collusion_attack(text_a: str, text_b: str, mode: str = "alternate_paragraphs") -> str:
    """
    Simulates collusion between recipient A and recipient B.
    
    Modes:
      - 'alternate_paragraphs': Takes alternating paragraphs from A and B.
      - 'alternate_sentences': Takes alternating sentences.
      - 'halves': First half from A, second half from B.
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
        words_a = text_a.split(" ")
        words_b = text_b.split(" ")
        mid_a = len(words_a) // 2
        mid_b = len(words_b) // 2
        return " ".join(words_a[:mid_a] + words_b[mid_b:])

    else:
        # Default alternate sentences
        sentences_a = text_a.split(". ")
        sentences_b = text_b.split(". ")
        combined = []
        max_len = max(len(sentences_a), len(sentences_b))
        for i in range(max_len):
            source = sentences_a if (i % 2 == 0 and i < len(sentences_a)) else sentences_b
            if i < len(source):
                combined.append(source[i])
        return ". ".join(combined)
