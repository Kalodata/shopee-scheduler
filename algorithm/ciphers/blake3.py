# -*- coding: utf-8 -*-
"""BLAKE3 keyed hash：压缩函数与 shared key 派生。"""
import struct

from algorithm.ciphers.primitives import MASK32, rol32


def _blake3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & MASK32
    state[d] = rol32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = rol32(state[b] ^ state[c], 20)
    state[a] = (state[a] + state[b] + my) & MASK32
    state[d] = rol32(state[d] ^ state[a], 24)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = rol32(state[b] ^ state[c], 25)


def blake3_compress(
    chaining_value: bytes,
    block: bytes,
    counter: int,
    block_length: int,
    flags: int,
) -> bytes:
    if len(chaining_value) != 32 or len(block) != 64:
        raise ValueError("BLAKE3 compression requires a 32-byte CV and 64-byte block")

    cv = list(struct.unpack("<8I", chaining_value))
    message = list(struct.unpack("<16I", block))
    state = cv + [
        0x6A09E667,
        0xBB67AE85,
        0x3C6EF372,
        0xA54FF53A,
        counter & MASK32,
        (counter >> 32) & MASK32,
        block_length,
        flags,
    ]
    schedule = list(range(16))
    permutation = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

    for _ in range(7):
        _blake3_g(state, 0, 4, 8, 12, message[schedule[0]], message[schedule[1]])
        _blake3_g(state, 1, 5, 9, 13, message[schedule[2]], message[schedule[3]])
        _blake3_g(state, 2, 6, 10, 14, message[schedule[4]], message[schedule[5]])
        _blake3_g(state, 3, 7, 11, 15, message[schedule[6]], message[schedule[7]])
        _blake3_g(state, 0, 5, 10, 15, message[schedule[8]], message[schedule[9]])
        _blake3_g(state, 1, 6, 11, 12, message[schedule[10]], message[schedule[11]])
        _blake3_g(state, 2, 7, 8, 13, message[schedule[12]], message[schedule[13]])
        _blake3_g(state, 3, 4, 9, 14, message[schedule[14]], message[schedule[15]])
        schedule = [schedule[index] for index in permutation]

    output = [(state[index] ^ state[index + 8]) & MASK32 for index in range(8)]
    output.extend((state[index + 8] ^ cv[index]) & MASK32 for index in range(8))
    return struct.pack("<16I", *output)


def _blake3_chunk_cv(chaining_value: bytes, chunk: bytes, chunk_index: int) -> bytes:
    """单 chunk（≤1024B）的 CV；末块只加 CHUNK_END，ROOT 留给根节点。"""
    blocks = [chunk[i:i + 64] for i in range(0, len(chunk), 64)] or [b""]
    cv = chaining_value
    last = len(blocks) - 1
    for idx, blk in enumerate(blocks):
        flags = 0x10  # KEYED_HASH
        if idx == 0:
            flags |= 0x01  # CHUNK_START
        if idx == last:
            flags |= 0x02  # CHUNK_END
        cv = blake3_compress(
            cv,
            blk.ljust(64, b"\x00"),
            counter=chunk_index,
            block_length=len(blk),
            flags=flags,
        )[:32]
    return cv


def _blake3_parent_cv(chaining_value: bytes, left: bytes, right: bytes,
                      root: bool = False) -> bytes:
    """父节点：block = left_cv || right_cv；CV 使用 key，t=0（沿用 KEYED_HASH）。"""
    flags = 0x10 | 0x04 | (0x08 if root else 0)  # KEYED_HASH | PARENT (+ ROOT)
    return blake3_compress(
        chaining_value,
        left + right,
        counter=0,
        block_length=64,
        flags=flags,
    )[:32]


def _blake3_subtree_cv(chaining_value: bytes, chunks: list[bytes], start_index: int,
                       root: bool = False) -> bytes:
    """按标准 BLAKE3 Merkle 二叉树（左侧满 2 的幂）递归折叠 chunk 列表（传入须至少含 2 个 chunk）。"""
    count = len(chunks)
    if count == 1:
        return _blake3_chunk_cv(chaining_value, chunks[0], start_index)
    left_count = 1 << ((count - 1).bit_length() - 1)
    left_cv = _blake3_subtree_cv(chaining_value, chunks[:left_count], start_index, root=False)
    right_cv = _blake3_subtree_cv(chaining_value, chunks[left_count:], start_index + left_count, root=False)
    return _blake3_parent_cv(chaining_value, left_cv, right_cv, root=root)


def derive_shared_key(chaining_value: bytes, material: bytes) -> bytes:
    """BLAKE3 keyed-hash (flags KEYED_HASH|ROOT) 派生 32 字节 key。

    ≤1024B 单 chunk；长 query（如 search_items）按标准 BLAKE3 chunk CV + Merkle 子树合并。
    """
    if len(material) <= 1024:
        blocks = [material[i:i + 64] for i in range(0, len(material), 64)] or [b""]
        cv = chaining_value
        last = len(blocks) - 1
        for idx, blk in enumerate(blocks):
            flags = 0x10  # KEYED_HASH
            if idx == 0:
                flags |= 0x01  # CHUNK_START
            if idx == last:
                flags |= 0x02 | 0x08  # CHUNK_END | ROOT
            cv = blake3_compress(
                cv,
                blk.ljust(64, b"\x00"),
                counter=0,
                block_length=len(blk),
                flags=flags,
            )[:32]
        return cv[:32]

    chunks = [material[i:i + 1024] for i in range(0, len(material), 1024)]
    return _blake3_subtree_cv(chaining_value, chunks, start_index=0, root=True)
