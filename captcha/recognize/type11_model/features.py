"""每题在候选网格 (dy ∈ DYS) × (tx ∈ [-pw+1, 280)) 上算一组特征，供组合/学习排序。"""
import cv2
import numpy as np

W, H = 280, 150
DYS = (0, 1, 2)
NAMES = ("inl_joint", "inl_color", "inl_grad", "gcorr", "sil", "sal", "ssd", "ring")


class Params:
    blur = 0.8
    tc = 14.0
    tg_abs = 10.0
    tg_rel = 0.5
    solid = 0.9
    rho = 0.85
    pi = 0.3
    min_vis = 0.6
    max_pix = 6000
    g_min = 12.0     # 块图像素梯度模长超过它才参与“纯梯度内点”


def _sobel(gray):
    return cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3), cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)


def _corr(image, templ):
    return cv2.matchTemplate(np.ascontiguousarray(image, np.float32), np.ascontiguousarray(templ, np.float32), cv2.TM_CCORR)


def _pad(a, ph, pw):
    return cv2.copyMakeBorder(np.ascontiguousarray(a, np.float32), ph, ph, pw, pw, cv2.BORDER_CONSTANT, value=0)


def prepare(bg, pz, prm=Params):
    ph, pw = pz.shape[:2]
    alpha = pz[:, :, 3].astype(np.float32) / 255.0
    solid = alpha >= prm.solid
    sm = solid.astype(np.float32)
    rgb = pz[:, :, :3].astype(np.float32)
    bgf = bg.astype(np.float32)
    s = prm.blur
    bgb = cv2.GaussianBlur(bgf, (0, 0), s)
    num = cv2.GaussianBlur(rgb * sm[:, :, None], (0, 0), s)
    den = cv2.GaussianBlur(sm, (0, 0), s)
    pzb = np.where(den[:, :, None] > 1e-3, num / np.maximum(den[:, :, None], 1e-3), rgb)
    wts = np.array([0.299, 0.587, 0.114], np.float32)
    bgray = bgb @ wts
    bgx, bgy = _sobel(bgray)
    fill = pzb.copy()
    if solid.any():
        fill[~solid] = pzb[solid].mean(0)
    pgx, pgy = _sobel(fill @ wts)
    inner = cv2.erode(solid.astype(np.uint8), np.ones((5, 5), np.uint8), borderValue=0) > 0
    ys, xs = np.nonzero(solid)
    if len(ys) > prm.max_pix:
        sel = np.linspace(0, len(ys) - 1, prm.max_pix).astype(int)
        ys, xs = ys[sel], xs[sel]
    ring = solid & ~(cv2.erode(solid.astype(np.uint8), np.ones((3, 3), np.uint8), borderValue=0) > 0)
    return {"ph": ph, "pw": pw, "alpha": alpha, "solid": solid, "inner": inner, "ring": ring,
            "ys": ys, "xs": xs, "n": len(ys), "c": pzb[ys, xs],
            "g": np.stack([pgx[ys, xs], pgy[ys, xs]], 1), "hasg": inner[ys, xs], "isring": ring[ys, xs],
            "pzb": pzb, "pgx": pgx, "pgy": pgy, "bgc": bgb, "bgray": bgray, "bgx": bgx, "bgy": bgy}


def _idf_sum(ok, valid, prm):
    f = (ok.sum(1) + 1.0) / (valid.sum(1) + 2.0)
    w = np.log(prm.pi * prm.rho / f + 1 - prm.pi)
    return (ok * w[:, None]).sum(0)


def _row_inliers(P, ty, txs, prm):
    rows = P["ys"] + ty
    row_ok = (rows >= 0) & (rows < H)
    cols = P["xs"][:, None] + txs[None, :]
    valid = row_ok[:, None] & (cols >= 0) & (cols < W)
    rc = np.clip(rows, 0, H - 1)[:, None]
    cc = np.clip(cols, 0, W - 1)
    cok = (np.abs(P["bgc"][rc, cc] - P["c"][:, None, :]).max(2) <= prm.tc) & valid
    bx, by = P["bgx"][rc, cc], P["bgy"][rc, cc]
    px, py = P["g"][:, 0][:, None], P["g"][:, 1][:, None]
    pm = np.hypot(px, py)
    dg = np.hypot(bx - px, by - py)
    gok = (dg <= prm.tg_abs + prm.tg_rel * np.maximum(pm, np.hypot(bx, by))) & valid
    hasg = P["hasg"][:, None]
    joint = cok & (gok | ~hasg)
    strong = hasg & (pm >= prm.g_min)
    gonly = gok & strong
    out = {
        "inl_joint": _idf_sum(joint, valid, prm),
        "inl_color": _idf_sum(cok, valid, prm),
        "inl_grad": _idf_sum(gonly, valid & strong, prm) if strong.any() else np.zeros(len(txs)),
        "ring": _idf_sum(cok & P["isring"][:, None], valid & P["isring"][:, None], prm),
        "vis": valid.sum(0) / max(P["n"], 1),
    }
    return out


def _maps(P, prm):
    """可用相关直接算的整幅特征图，下标 [ty+ph, tx+pw]。"""
    ph, pw = P["ph"], P["pw"]
    solid = P["solid"].astype(np.float32)
    ones = _pad(np.ones((H, W), np.float32), ph, pw)
    nvis = np.maximum(_corr(ones, solid), 1.0)
    # 梯度方向相关（带符号）
    pm = np.hypot(P["pgx"], P["pgy"])
    wp = np.clip(pm / 25.0, 0, 1) * P["inner"]
    bm = np.hypot(P["bgx"], P["bgy"])
    wb = np.clip(bm / 25.0, 0, 1)
    upx, upy = P["pgx"] / np.maximum(pm, 1e-6) * wp, P["pgy"] / np.maximum(pm, 1e-6) * wp
    ubx, uby = P["bgx"] / np.maximum(bm, 1e-6) * wb, P["bgy"] / np.maximum(bm, 1e-6) * wb
    gcorr = _corr(_pad(ubx, ph, pw), upx) + _corr(_pad(uby, ph, pw), upy)
    # 轮廓法向与底图梯度（倍角表示，不分极性）
    soft = cv2.GaussianBlur(P["alpha"], (0, 0), 1.2)
    nx, ny = _sobel(soft)
    nm = np.hypot(nx, ny)
    band = (cv2.dilate(solid, np.ones((3, 3), np.uint8)) - cv2.erode(solid, np.ones((3, 3), np.uint8), borderValue=0)) > 0
    wn = band * (nm > 1e-3)
    th_n = np.arctan2(ny, nx)
    th_b = np.arctan2(P["bgy"], P["bgx"])
    sil = (_corr(_pad(np.cos(2 * th_b) * wb, ph, pw), np.cos(2 * th_n) * wn)
           + _corr(_pad(np.sin(2 * th_b) * wb, ph, pw), np.sin(2 * th_n) * wn)) / max(float(wn.sum()), 1.0)
    # 显著性：底图各像素与“行内主色”的差（按行取中位数），在掩码下取平均
    med = np.median(P["bgc"], axis=1, keepdims=True)
    salmap = np.clip(np.abs(P["bgc"] - med).max(2) / 40.0, 0, 1)
    sal = _corr(_pad(salmap, ph, pw), solid) / nvis
    # 颜色均方差（取负）
    total = np.zeros_like(nvis)
    for c in range(3):
        b = _pad(P["bgc"][:, :, c], ph, pw)
        p = P["pzb"][:, :, c]
        total += _corr(ones, solid * p * p) - 2 * _corr(b, solid * p) + _corr(b * b, solid)
    ssd = -np.sqrt(np.maximum(total / nvis, 0) / 3.0)
    return {"gcorr": gcorr, "sil": sil, "sal": sal, "ssd": ssd}


def compute(bg, pz, y, prm=Params, dys=DYS):
    """返回 (txs, feats)：feats[name] 形状 (len(dys), len(txs))；不可用候选为 nan。"""
    P = prepare(bg, pz, prm)
    ph, pw = P["ph"], P["pw"]
    txs = np.arange(-pw + 1, W)
    feats = {k: np.full((len(dys), len(txs)), np.nan, np.float32) for k in NAMES + ("vis",)}
    if P["n"] < 12:
        return txs, feats, P
    maps = _maps(P, prm)
    for k, dy in enumerate(dys):
        ty = y + dy
        r = _row_inliers(P, ty, txs, prm)
        for name in ("inl_joint", "inl_color", "inl_grad", "ring", "vis"):
            feats[name][k] = r[name]
        row = ty + ph
        if 0 <= row < maps["gcorr"].shape[0]:
            for name in ("gcorr", "sil", "sal", "ssd"):
                feats[name][k] = maps[name][row, 1:1 + len(txs)]
    bad = ~(feats["vis"] >= prm.min_vis)
    for name in NAMES:
        feats[name][bad] = np.nan
    return txs, feats, P


def zscore(a):
    m = np.nanmean(a); s = np.nanstd(a)
    return (a - m) / (s if s > 1e-9 else 1.0)
