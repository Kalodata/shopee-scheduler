"""协议使用的 xxHash32。"""
_XXP1, _XXP2, _XXP3, _XXP4, _XXP5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393
_XXM = 0xffffffff


def _rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & _XXM


def xxhash32(data, seed=0):
    data = bytes(data)
    ln = len(data)
    i = 0
    if ln >= 16:
        v1 = (seed + _XXP1 + _XXP2) & _XXM
        v2 = (seed + _XXP2) & _XXM
        v3 = seed & _XXM
        v4 = (seed - _XXP1) & _XXM
        while i <= ln - 16:
            for j in range(4):
                k = int.from_bytes(data[i:i + 4], "little")
                i += 4
                v = (v1, v2, v3, v4)[j]
                v = (v + k * _XXP2) & _XXM
                v = _rotl32(v, 13)
                v = (v * _XXP1) & _XXM
                if j == 0:
                    v1 = v
                elif j == 1:
                    v2 = v
                elif j == 2:
                    v3 = v
                else:
                    v4 = v
        h = (_rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12) + _rotl32(v4, 18)) & _XXM
    else:
        h = (seed + _XXP5) & _XXM
    h = (h + ln) & _XXM
    while i + 4 <= ln:
        k = int.from_bytes(data[i:i + 4], "little")
        i += 4
        h = (h + k * _XXP3) & _XXM
        h = _rotl32(h, 17)
        h = (h * _XXP4) & _XXM
    while i < ln:
        h = (h + data[i] * _XXP5) & _XXM
        h = _rotl32(h, 11)
        h = (h * _XXP1) & _XXM
        i += 1
    h ^= h >> 15
    h = (h * _XXP2) & _XXM
    h ^= h >> 13
    h = (h * _XXP3) & _XXM
    h ^= h >> 16
    return h


