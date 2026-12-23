"""兼容旧导入；Android / iOS 共用的 selector 哈希见 algorithm.ciphers.selectors。"""
from algorithm.ciphers.selectors import (
    MASK32, MASK64, SELECTOR_FUNCTIONS, ror32, ror64,
    selector1, selector2, selector3, selector4, selector5,
    selector6, selector7, selector8, selector9, xxhash32,
)

__all__ = [
    "MASK32", "MASK64", "SELECTOR_FUNCTIONS", "ror32", "ror64", "selector1", "selector2",
    "selector3", "selector4", "selector5", "selector6", "selector7", "selector8", "selector9",
    "xxhash32",
]
