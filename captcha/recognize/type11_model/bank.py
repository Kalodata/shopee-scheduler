"""按块图 MD5 建的题库：同一块图再次出现时，把新底图与已知底图配准，答案 = 已知答案 + dx（精确解）。"""
import cv2
import numpy as np


def register(a, b, min_ncc=0.9):
    """找 (dx, dy) 使 a(x, y) 的内容出现在 b(x+dx, y+dy)。返回 (dx, dy, ncc) 或 None。"""
    ga = cv2.cvtColor(a, cv2.COLOR_RGB2GRAY).astype(np.float32)
    gb = cv2.cvtColor(b, cv2.COLOR_RGB2GRAY).astype(np.float32)
    best = None
    pad = 60
    gbp = cv2.copyMakeBorder(gb, pad, pad, pad, pad, cv2.BORDER_REFLECT)
    for (x0, y0, w, h) in ((60, 30, 160, 90), (20, 20, 110, 110), (150, 20, 110, 110)):
        t = ga[y0:y0 + h, x0:x0 + w]
        if t.std() < 3:
            continue
        res = cv2.matchTemplate(gbp, t, cv2.TM_CCOEFF_NORMED)
        _, mx, _, loc = cv2.minMaxLoc(res)
        cand = (int(loc[0] - pad - x0), int(loc[1] - pad - y0), float(mx))
        if best is None or cand[2] > best[2]:
            best = cand
    return best if best and best[2] >= min_ncc else None


class PieceBank:
    def __init__(self):
        self.entries = {}          # piece_md5 -> [(bg uint8, x, y_coordinate)]

    def add(self, piece_md5, bg, x, y):
        self.entries.setdefault(piece_md5, []).append((bg, int(x), int(y)))

    def lookup(self, piece_md5, bg, y):
        """命中返回 {"x", "ncc", "dy_ok"}；垂直位移必须与 y_coordinate 之差一致（±1）才算数。"""
        best = None
        for kbg, kx, ky in self.entries.get(piece_md5, ()):
            r = register(kbg, bg)
            if r is None:
                continue
            dx, dy, ncc = r
            if abs(dy - (y - ky)) > 1:
                continue
            if best is None or ncc > best["ncc"]:
                best = {"x": kx + dx, "ncc": ncc, "dy_ok": True}
        return best
