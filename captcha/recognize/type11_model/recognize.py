"""type 11（拖拽还原）识别入口：给底图 base64、块图 base64、y_coordinate，返回块图应放的水平位置 x。

三条信号：
  1. 块图题库（可选）：同一块图再次出现时，把新底图与库里底图配准，x = 记录 x + 位移，精确解；
  2. 学习型相关匹配（model.py）：主信号，对一张新图给出 x 的概率分布；
  3. 手工低层特征投票（features.py）：与模型做一致性门控，一致则升级置信度。

坐标：x 是块图整帧左缘在 280×150 底图上的横坐标（可为负、可伸出右边）；块图顶边 y_top = y_coordinate + 1。
x 是目标位置，不是手柄位移。拖拽答案怎么提交没有接入，见 README「提交」。
"""
import base64
import hashlib
import io

import numpy as np
from PIL import Image

from . import model as M
from .features import compute as feat_compute, NAMES
from .bank import PieceBank


def _decode(text, mode):
    """base64（可带 data: 前缀）→ (原始字节, 数组)。解不出来统一报 ValueError，接口按 403 返回。"""
    try:
        if "," in text:
            text = text.split(",", 1)[1]
        raw = base64.b64decode(text)
        return raw, np.asarray(Image.open(io.BytesIO(raw)).convert(mode))
    except Exception as error:
        raise ValueError("验证码图片解码失败") from error


CORE = ("inl_joint", "inl_color", "ring", "inl_grad", "gcorr", "sil")
# 块图不透明像素少于这个数就不作答：276 道题里有 5 道块图只有 2×2 ~ 15×12（服务端抠图失败或极小的黑块），
# 其中带盲标的两道模型都答错了；正常块图的 5% 分位是 250 个像素。
MIN_SOLID = 150


def _vote(txs, prof, tol=3):
    """手工特征各自取峰，加权（按锐度）投票出一个 x 和同意的特征数。"""
    peaks = []
    for name in CORE:
        v = prof.get(name)
        if v is None or np.all(np.isnan(v)):
            continue
        k = int(np.nanargmax(v))
        far = np.abs(txs - txs[k]) > 6
        rest = v[far & ~np.isnan(v)]
        sd = np.nanstd(v)
        sharp = float((v[k] - rest.max()) / (sd + 1e-9)) if rest.size else 0.0
        peaks.append((int(txs[k]), min(max(sharp, 0.0), 6.0) + 0.25))
    if not peaks:
        return None, 0
    best = None
    for x, _ in peaks:                       # 以每个峰为中心，取 ±tol 内权重和最大的一簇
        sup = sum(w for px, w in peaks if abs(px - x) <= tol)
        if best is None or sup > best[0]:
            best = (sup, x)
    members = sorted((px, w) for px, w in peaks if abs(px - best[1]) <= tol)
    acc, half = 0.0, sum(w for _, w in members) / 2
    x = members[0][0]
    for px, w in members:                    # 簇内按权重取中位数
        acc += w
        if acc >= half:
            x = px
            break
    return int(x), len(members)


def _feature_profile(values):
    """沿纵向候选取最大值；全NaN横向位置保留无效标记，不参与归约。"""
    valid_columns = np.any(~np.isnan(values), axis=0)
    if not np.any(valid_columns):
        return None
    profile = np.full(values.shape[1], np.nan, dtype=values.dtype)
    profile[valid_columns] = np.nanmax(values[:, valid_columns], axis=0)
    return profile


class Type11Recognizer:
    """加载一个或多个训练好的模型，可选挂一个块图题库。"""

    def __init__(self, model_paths, device=M.DEV, bank=None, tta=True):
        paths = model_paths if isinstance(model_paths, (list, tuple)) else [model_paths]
        self.nets = [M.load_model(p, device) for p in paths]
        self.bank = bank if bank is not None else PieceBank()
        self.tta = tta

    # ---------- 低层接口：直接给数组 ----------
    def locate_arrays(self, bg, pz, y, piece_md5=None):
        """bg uint8 (150,280,3)，pz uint8 RGBA，y=y_coordinate。返回 dict；块图无效时返回 None。"""
        if bg.shape[:2] != (M.H, M.W):
            # 301 份抓包的底图全是 280×150；别的尺寸下块图比例和 y 的含义都没验证过，不猜。
            raise ValueError("type 11 底图应为 280×150，实际 " + str(bg.shape[1]) + "×" + str(bg.shape[0]))
        if int((pz[:, :, 3] >= 230).sum()) < MIN_SOLID:
            return None
        # 1) 题库精确命中
        if piece_md5 is not None:
            hit = self.bank.lookup(piece_md5, bg, y)
            if hit is not None:
                return {"x": int(hit["x"]), "y_top": y + 1, "grade": "exact_bank",
                        "source": "bank", "bank_ncc": hit["ncc"]}
        # 2) 学习模型
        txs, p = M.predict_prob(self.nets, bg, pz, y, tta=self.tta)
        k = int(np.argmax(p))
        x_model = int(txs[k]); conf = float(p[max(k - 3, 0):k + 4].sum())
        # 3) 手工特征投票
        _, F, _ = feat_compute(bg, pz, y)
        prof = {n: _feature_profile(F[n]) for n in NAMES}
        x_vote, vote_n = _vote(txs, prof)
        agree = x_vote is not None and abs(x_model - x_vote) <= 3
        if agree:
            grade, x = "high", int(round((x_model + x_vote) / 2))
        elif conf >= 0.8:
            grade, x = "high", x_model
        elif conf >= 0.5:
            grade, x = "medium", x_model
        else:
            grade, x = "low", x_model
        return {"x": int(x), "y_top": y + 1, "grade": grade, "source": "model",
                "x_model": x_model, "x_vote": x_vote, "model_conf": conf, "vote_features": vote_n}

    # ---------- 高层接口：吃 captcha_body ----------
    def locate(self, bg_img, puzzle_img, y_coordinate, remember=False):
        """bg_img / puzzle_img 为 base64（可带 data: 前缀），y_coordinate 为 generate 返回的原值。

        块图过小或无效时返回 None（这类题没法答，应刷新换题）。"""
        _, bg = _decode(bg_img, "RGB")
        praw, pz = _decode(puzzle_img, "RGBA")
        pmd5 = hashlib.md5(praw).hexdigest()
        res = self.locate_arrays(bg, pz, int(y_coordinate), piece_md5=pmd5)
        if res is None:
            return None
        res["piece_md5"] = pmd5
        if remember and res["grade"] in ("high", "exact_bank"):
            self.bank.add(pmd5, bg, res["x"], int(y_coordinate))
        return res
