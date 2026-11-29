from src.tracing.scoring import evaluate_attribution


def test_positive_attribution():
    registry = {
        "U1": {"id": "U1", "name": "Alice", "codeword_bits": "10110010110100111010010111010010"},
        "U2": {"id": "U2", "name": "Bob", "codeword_bits": "01001101001011000101101000101101"},
    }

    # Leaked bits match Alice
    extractions = {
        "L1": "10110010110100111010010111010010" * 3,
        "L2": "10110010110100111010010111010010" * 3,
        "L3": "",
        "L4": "",
    }

    res = evaluate_attribution(extractions, registry)
    assert res.verdict == "IDENTIFIED"
    assert res.leaker_id == "U1"
    assert res.confidence_pct > 80.0
    assert res.margin > 0.20
    assert res.suspects == ["U1"]
    assert res.tardos_scores == []


def test_inconclusive_on_weak_evidence():
    registry = {
        "U1": {"id": "U1", "name": "Alice", "codeword_bits": "1111000011110000"},
        "U2": {"id": "U2", "name": "Bob", "codeword_bits": "1111000011110001"},  # Very close
    }

    # Ambiguous or very short bits
    extractions = {
        "L1": "1111",  # Too short
        "L2": "",
        "L3": "",
        "L4": "",
    }

    res = evaluate_attribution(extractions, registry)
    # Must declare INCONCLUSIVE to avoid false accusations
    assert res.verdict == "INCONCLUSIVE"
    assert res.leaker_id is None
    assert res.suspects == []
    assert res.tardos_scores == []
