class MT19937:
    """与 native sub_249CF8 使用的 32 位 MT19937 状态兼容。"""

    def __init__(self, seed: int):
        self.state = [seed & 0xFFFFFFFF]
        for index in range(1, 624):
            previous = self.state[index - 1]
            self.state.append(
                (0x6C078965 * (previous ^ (previous >> 30)) + index) & 0xFFFFFFFF
            )
        self.index = 624

    def _twist(self) -> None:
        for index in range(624):
            value = (self.state[index] & 0x80000000) | (
                    self.state[(index + 1) % 624] & 0x7FFFFFFF
            )
            self.state[index] = (
                                        self.state[(index + 397) % 624]
                                        ^ (value >> 1)
                                        ^ (0x9908B0DF if value & 1 else 0)
                                ) & 0xFFFFFFFF
        self.index = 0

    def next_uint32(self) -> int:
        if self.index >= 624:
            self._twist()

        value = self.state[self.index]
        self.index += 1
        value ^= value >> 11
        value ^= (value << 7) & 0x9D2C5680
        value ^= (value << 15) & 0xEFC60000
        value ^= value >> 18
        return value & 0xFFFFFFFF
