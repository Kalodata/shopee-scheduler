"""type 11（拖拽还原：把抠出来的部件拖回场景里的原位）识别。

入口：
    from verify.recognize_type11 import Type11Recognizer
    rec = Type11Recognizer("verify/models/type11_matcher.pt")
    res = rec.locate(bg_img_b64, puzzle_img_b64, y_coordinate)   # res["x"] 即块图左缘目标横坐标
见 README.md。
"""
from .recognize import Type11Recognizer
from .bank import PieceBank

__all__ = ["Type11Recognizer", "PieceBank"]
