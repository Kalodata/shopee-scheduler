def rc4_prga(key: bytes, length: int) -> bytes:
    """SDK 变种只使用 RC4 PRGA 输出，不与输入字节异或。"""
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]

    output = bytearray()
    i = j = 0
    for _ in range(length):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        output.append(state[(state[i] + state[j]) & 0xFF])
    return bytes(output)
