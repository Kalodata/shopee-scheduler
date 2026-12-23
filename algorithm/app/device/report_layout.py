"""report选择顺序；ID阶段42有28组位图对照，BR已核对原JNI当前状态分支。"""

# (位号, 未置位时的槽, 置位时的槽)。None表示只省略该槽。
# 与PDP的完整44槽路径不同；位图输入必须来自实际SDK状态或明确诊断输入。
CHOICES = {
    0: (29, 27), 3: (20, 36), 4: (7, 19), 5: (23, None),
    7: (24, 32), 8: (13, 11), 9: (37, None), 10: (3, 4),
    11: (8, 35), 12: (0, 26), 13: (1, 28), 16: (30, 18),
    17: (14, 2), 18: (9, 21), 19: (22, 25), 21: (34, 31),
    22: (10, 33), 63: (17, 15),
}
ZERO_ORDER = [1, 9, 0, 8, 13, 7, 34, 29, 17, 10, 23, 3, 22, 30, 24,
              37, 14, 20, 38, 16, 39, 40, 41, 42, 43]


def report_order(bitmap):
    replacements = {a: b for bit, (a, b) in CHOICES.items() if bitmap >> bit & 1}
    return [replacements.get(slot, slot) for slot in ZERO_ORDER
            if replacements.get(slot, slot) is not None]
