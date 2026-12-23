"""Threefish-512 block cipher primitive used by iOS signature v2."""

from __future__ import annotations

import struct

MASK64 = 0xFFFFFFFFFFFFFFFF
_C240 = 0x1BD11BDAA9FC1A22
_PERM512 = (2, 1, 4, 7, 6, 5, 0, 3)
_INV_PERM512 = (6, 1, 0, 7, 2, 5, 4, 3)
_R512 = (
    (46, 36, 19, 37),
    (33, 27, 14, 42),
    (17, 49, 36, 39),
    (44, 9, 54, 56),
    (39, 30, 34, 24),
    (13, 50, 10, 17),
    (25, 29, 39, 43),
    (8, 35, 56, 22),
)


def _rol64(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (64 - bits))) & MASK64


def _ror64(value: int, bits: int) -> int:
    return ((value >> bits) | (value << (64 - bits))) & MASK64


def _prepare_key_and_tweak(key64: bytes, tweak16: bytes) -> tuple[list[int], list[int]]:
    if len(key64) != 64:
        raise ValueError(f"Threefish-512 key must be 64 bytes, got {len(key64)}")
    if len(tweak16) != 16:
        raise ValueError(f"Threefish-512 tweak must be 16 bytes, got {len(tweak16)}")
    key_words = list(struct.unpack("<8Q", key64))
    parity = _C240
    for word in key_words:
        parity ^= word
    key_words.append(parity)
    t0, t1 = struct.unpack("<2Q", tweak16)
    return key_words, [t0, t1, t0 ^ t1]


def _subkey(key_words: list[int], tweak_words: list[int], round_idx: int) -> list[int]:
    sk = [key_words[(round_idx + i) % 9] for i in range(8)]
    sk[5] = (sk[5] + tweak_words[round_idx % 3]) & MASK64
    sk[6] = (sk[6] + tweak_words[(round_idx + 1) % 3]) & MASK64
    sk[7] = (sk[7] + round_idx) & MASK64
    return sk


def threefish512_encrypt_block(key64: bytes, tweak16: bytes, pt64: bytes) -> bytes:
    """Encrypt one 64-byte block with Threefish-512 (72 rounds)."""
    if len(pt64) != 64:
        raise ValueError(f"Threefish-512 block must be 64 bytes, got {len(pt64)}")
    key_words, tweak_words = _prepare_key_and_tweak(key64, tweak16)
    state = list(struct.unpack("<8Q", pt64))

    for round_no in range(72):
        if round_no % 4 == 0:
            sk = _subkey(key_words, tweak_words, round_no // 4)
            state = [(state[i] + sk[i]) & MASK64 for i in range(8)]
        rots = _R512[round_no & 7]
        for pair_idx in range(4):
            even_idx = 2 * pair_idx
            odd_idx = even_idx + 1
            a = (state[even_idx] + state[odd_idx]) & MASK64
            b = _rol64(state[odd_idx], rots[pair_idx]) ^ a
            state[even_idx] = a
            state[odd_idx] = b
        state = [state[idx] for idx in _PERM512]

    final_sk = _subkey(key_words, tweak_words, 18)
    state = [(state[i] + final_sk[i]) & MASK64 for i in range(8)]
    return struct.pack("<8Q", *state)


def threefish512_decrypt_block(key64: bytes, tweak16: bytes, ct64: bytes) -> bytes:
    """Decrypt one 64-byte block with Threefish-512 (72 rounds)."""
    if len(ct64) != 64:
        raise ValueError(f"Threefish-512 block must be 64 bytes, got {len(ct64)}")
    key_words, tweak_words = _prepare_key_and_tweak(key64, tweak16)
    state = list(struct.unpack("<8Q", ct64))

    final_sk = _subkey(key_words, tweak_words, 18)
    state = [(state[i] - final_sk[i]) & MASK64 for i in range(8)]

    for round_no in range(71, -1, -1):
        state = [state[idx] for idx in _INV_PERM512]
        rots = _R512[round_no & 7]
        for pair_idx in range(4):
            even_idx = 2 * pair_idx
            odd_idx = even_idx + 1
            a_out = state[even_idx]
            b_out = state[odd_idx]
            b_in = _ror64(b_out ^ a_out, rots[pair_idx])
            a_in = (a_out - b_in) & MASK64
            state[even_idx] = a_in
            state[odd_idx] = b_in
        if round_no % 4 == 0:
            sk = _subkey(key_words, tweak_words, round_no // 4)
            state = [(state[i] - sk[i]) & MASK64 for i in range(8)]

    return struct.pack("<8Q", *state)
