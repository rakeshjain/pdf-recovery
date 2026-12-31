"""Tests for the pattern generator module."""

from pdf_recovery.pattern import (
    MIDDLE_SET,
    TOTAL_CANDIDATES,
    MaskedPattern,
    candidate_to_index,
    index_to_candidate,
    matches_pattern,
)


def test_total_candidates():
    assert TOTAL_CANDIDATES == 1_188_137_600_000  # noqa: PLR2004  # computed search-space size from pattern field sizes


def test_index_to_candidate_roundtrip():
    for idx in [0, 1, 26, 100, 1_000_000, TOTAL_CANDIDATES - 1]:
        cand = index_to_candidate(idx)
        assert cand is not None
        back = candidate_to_index(cand)
        assert back == idx, f"roundtrip failed at idx {idx}"


def test_first_and_last():
    first = index_to_candidate(0)
    assert first == b"AAAAA0000A"
    last = index_to_candidate(TOTAL_CANDIDATES - 1)
    assert last == b"ZZZTZ9999Z"


def test_middle_set_last_char_is_t():
    assert MIDDLE_SET[-1] == ord("T")


def test_pattern_validation():
    assert matches_pattern("ABCFA0000Z") is True
    assert matches_pattern("abcFA0000Z") is False  # lowercase
    assert matches_pattern("ABCFA0000Z!") is False  # wrong length
    assert matches_pattern("ABCXAA0000Z") is False  # X not in middle set


def test_mask_akhxxxxx6b_size():
    mask = MaskedPattern("AKHXXXXX6B")
    assert len(mask) == 260_000  # noqa: PLR2004  # masked space size for AKHXXXXX6B = 10 * 26 * 1000


def test_mask_fixed_positions():
    mask = MaskedPattern("AKHXXXXX6B")
    first = mask.candidate_at(0)
    assert first[0:3] == b"AKH"
    assert first[8:9] == b"6"
    assert first[9:10] == b"B"


def test_mask_roundtrip():
    mask = MaskedPattern("AKHXXXXX6B")
    for i in [0, 1, 100, 12345, 259999, len(mask) - 1]:
        cand = mask.candidate_at(i)
        assert cand is not None
        j = mask.index_of(cand)
        assert j == i, f"mask roundtrip failed at {i}"

    assert mask.index_of(b"AKHPC1856B") is not None


def test_mask_invalid_char():
    try:
        MaskedPattern("AKHXXXXX6!")
        raise AssertionError("should have raised ValueError")
    except ValueError:
        pass
