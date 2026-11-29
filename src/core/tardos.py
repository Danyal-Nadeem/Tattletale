"""
Tardos probabilistic fingerprinting codes.

Every position ``i`` of the code has a secret bias ``p_i`` drawn from the (cut-off)
arcsine distribution; a recipient's codeword bit is ``1`` with probability ``p_i``.
Both the biases and the per-recipient bits are produced by HMAC-SHA256 PRF streams
keyed with the owner key, so codewords are exactly as unforgeable as the plain HMAC
codewords they replace, while being distributed the way Tardos' accusation
statistic requires.

Accusation has two parts:
  1. per-recipient Tardos score (``tardos_accusation_scores``) against ``tardos_threshold``;
  2. a per-recipient likelihood-ratio test (``tardos_accusation_log_lr`` /
     ``tardos_coalition_pair``) that models the leak as a splice of the tested recipient and one
     partner and uses mixed columns (both bit values seen) as extra evidence. Each accusation is
     Markov-bounded (``P(innocent named) <= epsilon1``, Bonferroni over recipients and layers)
     for any noise in the recovered word, because it only ever compares the tested recipient's
     real bits against a random codeword. (An earlier joint pair statistic named
     "leaker + any innocent matching a few corrupted positions": up to 14% of single leaks with
     1-2 flipped whitespace characters on a short document. It is gone.)

Known limitation (measured, not theoretical): the code is only ``CODEWORD_BITS = 64`` long
(kept short so frame/carrier capacity survives excerpting). Tardos' length bound is
O(c^2 log(N/eps)), far above 64 for c = 2, eps = 1e-3. A second colluder is named only if the
splice leaves about ``ln(N * tests / eps)`` ~ 9.6 nats of evidence on them, i.e. roughly eight
positions where only they explain ``y`` (or enough mixed columns). Measured, N = 5, two colluders:
  * ~900-word document (frame repeated ~6x, mixed columns available), seeded harness in
    ``tests/test_tardos.py``: exact pair named in 40/40 half-splices and 17/40 alternating
    paragraph/sentence splices, no innocent ever;
  * 135-word benchmark document (< 1 frame, one observation per column, no mixed columns): the
    dominant colluder reaches the threshold alone in every half-splice, the second never does, and
    alternating splices leave ~5-6 nats per colluder, so both-colluder catch is 0%.
"""

import hashlib
import hmac
import math
from typing import Dict, List, Optional, Sequence, Tuple, Any

import numpy as np

from src.config import (
    CODEWORD_BITS,
    TARDOS_MIXED_MIN_COLUMNS,
    TARDOS_PAIR_EPSILON1,
    TARDOS_Z_FACTOR,
)

# Arcsine cutoff: biases are clamped to [T0, 1 - T0].  Without a cutoff the scores
# of positions with p_i -> 0 or 1 are unbounded (sqrt((1-p)/p)); 0.01 caps a single
# position's contribution at ~9.9 while keeping the distribution close to arcsine.
TARDOS_CUTOFF = 0.01

_U64 = float(1 << 64)


def _prf_unit(owner_key: str, message: str) -> float:
    """HMAC-SHA256(owner_key, message) -> uniform float in [0, 1) from the first 64 bits."""
    digest = hmac.new(owner_key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    return int.from_bytes(digest[:8], "big") / _U64


def tardos_bias_vector(owner_key: str, doc_id: str, length: int) -> List[float]:
    """
    Deterministic per-position biases ``p_i = clamp(sin^2(pi * u_i / 2), T0, 1 - T0)``
    with ``u_i`` uniform from ``HMAC-SHA256(owner_key, "bias:{doc_id}:{i}")`` and
    cutoff ``T0 = TARDOS_CUTOFF = 0.01``.  ``sin^2(pi u / 2)`` for uniform ``u`` is the
    arcsine (Beta(1/2, 1/2)) distribution.
    """
    biases = []
    for i in range(length):
        u = _prf_unit(owner_key, f"bias:{doc_id}:{i}")
        p = math.sin(math.pi * u / 2.0) ** 2
        biases.append(min(max(p, TARDOS_CUTOFF), 1.0 - TARDOS_CUTOFF))
    return biases


def generate_tardos_codeword(owner_key: str, doc_id: str, recipient_id: str) -> bytes:
    """
    Tardos codeword of ``CODEWORD_BITS`` bits, packed MSB-first into bytes.
    Bit ``i`` is ``1`` iff ``v_i < p_i`` where ``v_i`` is uniform from
    ``HMAC-SHA256(owner_key, "cw:{doc_id}:{recipient_id}:{i}")``.
    """
    bias = tardos_bias_vector(owner_key, doc_id, CODEWORD_BITS)
    bits = [
        1 if _prf_unit(owner_key, f"cw:{doc_id}:{recipient_id}:{i}") < bias[i] else 0
        for i in range(CODEWORD_BITS)
    ]
    out = bytearray()
    for start in range(0, CODEWORD_BITS, 8):
        byte = 0
        for bit in bits[start:start + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def tardos_accusation_scores(
    y: str,
    registry: Dict[str, Dict[str, Any]],
    bias: List[float],
) -> List[Tuple[str, float]]:
    """
    Symmetric Tardos accusation score of every recipient against the recovered word ``y``
    ('0' / '1' / '?' for erasure), sorted descending.

    ``S_j = sum_i U(X_ji, y_i, p_i) / sqrt(n_scored)`` where, for ``y_i = 1``,
    ``U = +sqrt((1-p)/p)`` if ``X_ji = 1`` else ``-sqrt(p/(1-p))``; for ``y_i = 0`` the
    terms are mirrored (``+sqrt(p/(1-p))`` if ``X_ji = 0`` else ``-sqrt((1-p)/p)``).
    Erasures score 0 and are excluded from ``n_scored``.  For an innocent recipient
    each term has mean 0 and variance 1, so the normalised score is ~N(0, 1).
    """
    length = min(len(y), len(bias))
    scored = [i for i in range(length) if y[i] in "01"]
    results: List[Tuple[str, float]] = []
    for r_id, info in registry.items():
        bits = info.get("codeword_bits", "")
        total = 0.0
        n = 0
        for i in scored:
            if i >= len(bits):
                continue
            p = bias[i]
            up = math.sqrt((1.0 - p) / p)
            down = math.sqrt(p / (1.0 - p))
            x = bits[i]
            if y[i] == "1":
                total += up if x == "1" else -down
            else:
                total += down if x == "0" else -up
            n += 1
        results.append((r_id, total / math.sqrt(n) if n else 0.0))
    results.sort(key=lambda t: t[1], reverse=True)
    return results


def tardos_threshold(length: int, num_recipients: int, epsilon1: float) -> float:
    """
    Accusation threshold on the length-normalised score:
    ``Z = TARDOS_Z_FACTOR * sqrt(2 * ln(num_recipients / epsilon1))``.
    Innocent scores are ~N(0, 1), so by a union bound over ``num_recipients`` the chance
    that any innocent exceeds ``Z`` is about ``epsilon1`` for ``TARDOS_Z_FACTOR = 1``.
    ``length`` is accepted for API symmetry; the normalisation makes ``Z`` length-independent.
    """
    if num_recipients < 1 or epsilon1 <= 0.0:
        raise ValueError("num_recipients must be >= 1 and epsilon1 > 0")
    return TARDOS_Z_FACTOR * math.sqrt(2.0 * math.log(max(num_recipients, 2) / epsilon1))


# Splice model behind the accusation likelihood ratio: y is assembled from two copies, ``b`` (the
# recipient under test) and a partner, and the source switches between consecutive scored
# positions with probability ``s``. Averaged over a slow and a fast chain so both long splices
# (halves, paragraphs) and fine interleavings (sentences) are modelled.
TARDOS_SWITCH_PROBABILITIES = (0.05, 0.25)
# Partners tried per recipient, best-matching to ``y`` first (chosen without looking at ``b``).
TARDOS_MAX_PARTNERS = 16


def _log_forward_pair(match_partner: np.ndarray, match_b: np.ndarray, switch: float) -> np.ndarray:
    """
    ``ln P(y)`` for every partner under the two-source splice chain (scaled forward algorithm).
    ``match_partner[a, k]`` / ``match_b[k]``: probability that the partner / ``b`` produces ``y`` at
    the k-th scored position (``1.0``/``0.0`` for a real bit, ``q_k`` for a random one).
    ``-inf`` where no source path explains ``y``.
    """
    n_partners, n_positions = match_partner.shape
    mass_a = np.full(n_partners, 0.5)
    mass_b = np.full(n_partners, 0.5)
    log_total = np.zeros(n_partners)
    for k in range(n_positions):
        next_a = match_partner[:, k] * ((1.0 - switch) * mass_a + switch * mass_b)
        next_b = match_b[k] * ((1.0 - switch) * mass_b + switch * mass_a)
        norm = next_a + next_b
        alive = norm > 0.0
        safe = np.where(alive, norm, 1.0)
        log_total = np.where(alive, log_total + np.log(safe), -np.inf)
        mass_a, mass_b = next_a / safe, next_b / safe
    return log_total


def _log_sum_exp(values: np.ndarray) -> float:
    with np.errstate(invalid="ignore"):
        return float(np.logaddexp.reduce(values))


def tardos_accusation_log_lr(
    y: str,
    registry: Dict[str, Dict[str, Any]],
    bias: List[float],
    mixed_columns: Sequence[int] = (),
) -> Dict[str, float]:
    """
    ``ln Λ_b`` for every recipient ``b``: how much better ``b``'s real codeword explains the
    recovered word than a random Tardos codeword would, given that the leak was spliced from
    ``b`` and some partner ``a`` (any other recipient).

    Evidence per partner ``a`` (``Λ_b = Σ_a N_a(x_b) / Σ_a E_{x_b}[N_a]``, uniform over partners):
      * scored positions of ``y``: the two-source splice chain (``TARDOS_SWITCH_PROBABILITIES``);
      * mixed columns (both bit values seen there, used from ``TARDOS_MIXED_MIN_COLUMNS`` up):
        the coalition must hold both values, i.e. ``x_b`` differs from ``x_a`` at every one.

    Why this is a valid test of "b is innocent": ``N_a`` is a sum over source paths of products of
    per-position factors, each position's factor in ``x_b`` appearing at most once per path, and
    ``x_b`` is independent across positions. Replacing ``b``'s factors by their expectation over
    ``x_bi ~ Bernoulli(p_i)`` (a random match probability ``q_i = p_i`` if ``y_i = 1`` else
    ``1 - p_i``; a random differing probability ``1 - p_i`` / ``p_i`` against ``x_ai = 1`` / ``0``)
    gives exactly ``E_{x_b}[N_a]``. So ``E[Λ_b] = 1`` for a fixed ``y`` and fixed other codewords,
    however ``y`` was produced (noise, erasures, a wrong consensus), and Markov gives
    ``P(Λ_b >= t) <= 1 / t``. An innocent bystander who matches a few corrupted positions of a
    single leaker's copy therefore cannot be accused, unlike with a joint pair statistic.
    """
    ids = list(registry)
    mixed = sorted({j for j in mixed_columns if 0 <= j < len(bias)})
    if len(mixed) < TARDOS_MIXED_MIN_COLUMNS:
        mixed = []
    mixed_set = set(mixed)
    positions = [i for i, c in enumerate(y[:len(bias)]) if c in "01" and i not in mixed_set]
    if len(ids) < 2 or not (positions or mixed):
        return {r_id: 0.0 for r_id in ids}

    width = len(bias)
    bits = np.full((len(ids), width), -1, dtype=np.int8)
    for row, r_id in enumerate(ids):
        word = registry[r_id].get("codeword_bits", "")[:width]
        bits[row, :len(word)] = [1 if c == "1" else 0 for c in word]
    y_bits = np.array([int(y[i]) for i in positions], dtype=np.int8)
    match = (bits[:, positions] == y_bits).astype(float)
    p = np.asarray(bias)
    q = np.where(y_bits == 1, p[positions], 1.0 - p[positions])
    bits_mixed = bits[:, mixed]
    p_mixed = p[mixed]

    result: Dict[str, float] = {}
    for row, r_id in enumerate(ids):
        others = [k for k in range(len(ids)) if k != row]
        others.sort(key=lambda k: -match[k].sum())
        partners = np.array(others[:TARDOS_MAX_PARTNERS])

        num = np.log(np.mean(
            [np.exp(_log_forward_pair(match[partners], match[row], s)) for s in TARDOS_SWITCH_PROBABILITIES],
            axis=0,
        ) + 1e-300) if positions else np.zeros(len(partners))
        den = np.log(np.mean(
            [np.exp(_log_forward_pair(match[partners], q, s)) for s in TARDOS_SWITCH_PROBABILITIES],
            axis=0,
        ) + 1e-300) if positions else np.zeros(len(partners))
        if mixed:
            partner_bits = bits_mixed[partners]
            differs = (partner_bits >= 0) & (bits_mixed[row] >= 0) & (partner_bits != bits_mixed[row])
            num = np.where(differs.all(axis=1), num, -np.inf)
            r = np.where(partner_bits == 1, 1.0 - p_mixed, p_mixed)
            den = den + np.log(r).sum(axis=1)
        result[r_id] = _log_sum_exp(num) - _log_sum_exp(den)
    return result


def tardos_accusation_log_threshold(num_recipients: int, num_tests: int, epsilon1: float) -> float:
    """
    ``ln(num_recipients * num_tests / epsilon1)``: ``Λ_b`` reaching it is a Markov p-value of at
    most ``epsilon1 / (num_recipients * num_tests)``, so a union over every recipient (and
    ``num_tests`` independent layer recoveries) bounds the chance of accusing any innocent by
    ``epsilon1``.
    """
    if num_recipients < 1 or epsilon1 <= 0.0:
        raise ValueError("need at least one recipient and epsilon1 > 0")
    return math.log(num_recipients * max(num_tests, 1) / epsilon1)


def tardos_coalition_pair(
    y: str,
    registry: Dict[str, Dict[str, Any]],
    bias: List[float],
    num_tests: int = 1,
    mixed_columns: Sequence[int] = (),
) -> Optional[Tuple[str, ...]]:
    """
    Names the colluding coalition from the recovered word, or ``None``. (Historic name: it names
    every individually significant recipient, two or more.)

    A recipient is named when ``ln Λ_b`` (``tardos_accusation_log_lr``) reaches
    ``tardos_accusation_log_threshold(N, num_tests, TARDOS_PAIR_EPSILON1)``, so the chance of
    naming any innocent is bounded by ``TARDOS_PAIR_EPSILON1`` whatever the noise in ``y``.
    Fewer than two such recipients -> ``None``: one name is a single-leak finding, which this stage
    never makes. ``mixed_columns`` are positions where the stream shows both bit values (see
    ``recover_mixed_columns``); they enter the likelihood ratio when there are at least
    ``TARDOS_MIXED_MIN_COLUMNS`` of them.
    """
    ids = list(registry)
    if len(ids) < 2:
        return None

    threshold = tardos_accusation_log_threshold(len(ids), num_tests, TARDOS_PAIR_EPSILON1)
    log_lr = tardos_accusation_log_lr(y, registry, bias, mixed_columns)
    named = [r_id for r_id in ids if log_lr[r_id] >= threshold]
    if len(named) < 2:
        return None
    return tuple(sorted(named, key=log_lr.__getitem__, reverse=True))
