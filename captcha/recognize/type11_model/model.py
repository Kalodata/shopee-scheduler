"""type 11（拖拽还原）识别的学习型相关匹配模型（SiamFC 风格）。

题面：底图 280×150 是缺了一个部件的场景，块图是从完整场景里抠出的那个部件（RGBA，尺寸不定）。
服务端已给出块图应放的纵坐标 y（块图顶边 ≈ y_coordinate + 1），唯一未知是水平位置 x。
把块图嵌入当作卷积核，在底图嵌入上做相关，得到每个水平位移的得分曲线，峰值即 x。

- 输入放大 2 倍后过 ResNet18 的 stem+layer1+layer2+layer3（layer2/3 上采样后与 layer1 拼接），特征步长 = 原图 2 像素；
- 块图画布左/上补 0~1 像素对齐奇偶相位：训练时真值恰好落在整格，推理时两个相位都算，合成 1 像素分辨率；
- 损失 = 真值行的一维交叉熵（高斯软标签）+ 0.5×全图交叉熵。

推理只需 Net + predict_profile / predict_prob；train / augment 等仅供复现训练。
"""
import math
import random
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
import torchvision

DEV = "mps" if torch.backends.mps.is_available() else ("cuda" if torch.cuda.is_available() else "cpu")
# 主干初始化权重复用仓库里二代识别已有的 ResNet18（verify/models/resnet18-f37072fd.pth）。
WEIGHTS = Path(__file__).resolve().parents[1] / "models" / "resnet18-f37072fd.pth"
MEAN = np.array([0.485, 0.456, 0.406], np.float32)
STD = np.array([0.229, 0.224, 0.225], np.float32)
W, H = 280, 150
BAND = 8   # 训练时只在真值行上下各 BAND 格内做相关


class Net(nn.Module):
    def __init__(self, dim=32, weights=WEIGHTS):
        super().__init__()
        r = torchvision.models.resnet18(weights=None)
        if weights is not None and Path(weights).is_file():
            r.load_state_dict(torch.load(weights, map_location="cpu", weights_only=True))
        self.stem = nn.Sequential(r.conv1, r.bn1, r.relu, r.maxpool)
        self.layer1, self.layer2, self.layer3 = r.layer1, r.layer2, r.layer3
        self.bg_head = nn.Sequential(nn.Conv2d(448, 128, 3, padding=1), nn.ReLU(inplace=True), nn.Conv2d(128, dim, 3, padding=1))
        self.pz_head = nn.Sequential(nn.Conv2d(449, 128, 3, padding=1), nn.ReLU(inplace=True), nn.Conv2d(128, dim, 3, padding=1))
        self.log_scale = nn.Parameter(torch.tensor(math.log(10.0)))

    def trunk(self, x):
        x = self.stem(x)
        f1 = self.layer1(x)
        f2 = self.layer2(f1)
        f3 = self.layer3(f2)
        f2 = F.interpolate(f2, size=f1.shape[-2:], mode="bilinear", align_corners=False)
        f3 = F.interpolate(f3, size=f1.shape[-2:], mode="bilinear", align_corners=False)
        return torch.cat([f1, f2, f3], 1)

    def embed_bg(self, x):
        return self.bg_head(self.trunk(x))

    def embed_piece(self, x, alpha):
        f = self.trunk(x)
        a = F.interpolate(alpha, size=f.shape[-2:], mode="area")
        return self.pz_head(torch.cat([f, a], 1))

    def train(self, mode=True):
        super().train(mode)
        for m in self.modules():          # BN 统计量保持预训练值
            if isinstance(m, nn.BatchNorm2d):
                m.eval()
        return self


def load_model(path, device=DEV):
    """读取训练好的权重，返回处于 eval 的模型。权重里已含主干，不必再读 ImageNet 初始化。"""
    net = Net(weights=None).to(device)
    net.load_state_dict(torch.load(path, map_location=device))
    net.eval()
    return net


def to_input(rgb):
    """float RGB (h,w,3) 0..255 → 放大 2 倍并标准化的 tensor (3, 2h, 2w)。"""
    t = torch.from_numpy(((rgb / 255.0 - MEAN) / STD).astype(np.float32)).permute(2, 0, 1)[None]
    return F.interpolate(t, scale_factor=2, mode="bilinear", align_corners=False)[0]


def piece_canvas(pz, px, py):
    """块图左补 px、上补 py 像素，右/下补到偶数尺寸。返回 (rgb 合成到灰底, alpha)。"""
    ph, pw = pz.shape[:2]
    Hc, Wc = ph + py, pw + px
    Hc += Hc % 2; Wc += Wc % 2
    rgb = np.full((Hc, Wc, 3), 127.5, np.float32)
    al = np.zeros((Hc, Wc), np.float32)
    a = pz[:, :, 3:4].astype(np.float32) / 255
    rgb[py:py + ph, px:px + pw] = pz[:, :, :3] * a + 127.5 * (1 - a)
    al[py:py + ph, px:px + pw] = a[:, :, 0]
    return rgb, al


def correlate(net, bg_emb, pz_emb, rows=None):
    """bg_emb (D,Hb,Wb)，pz_emb (D,hp,wp) → 得分图；完整图大小 (Hb+hp-1, Wb+wp-1)，下标 [j,i] 对应位移 (i-(wp-1), j-(hp-1)) 格。

    rows=(j0, j1) 时只算完整图的第 j0..j1-1 行（返回 (j1-j0, Wb+wp-1)），训练和推理都只需要真值行附近的一条带。"""
    hp, wp = pz_emb.shape[-2:]
    padded = F.pad(bg_emb, (wp - 1, wp - 1, hp - 1, hp - 1))
    if rows is not None:
        j0, j1 = rows
        padded = padded[:, j0:j1 + hp - 1]
    out = F.conv2d(padded[None], pz_emb[None])[0, 0]
    return out / math.sqrt(hp * wp) * net.log_scale.exp()


@torch.no_grad()
def predict_profile(net, bg, pz, y, dys=(0, 1, 2)):
    """返回 (txs, profile[len(dys), len(txs)])：x 方向 1 像素分辨率的得分，txs 为块图左缘横坐标。"""
    pw = pz.shape[1]
    txs = np.arange(-pw + 1, W)
    prof = np.full((len(dys), len(txs)), np.nan, np.float32)
    dev = next(net.parameters()).device
    be = net.embed_bg(to_input(bg.astype(np.float32))[None].to(dev))[0]
    cache = {}
    for k, dy in enumerate(dys):
        yt = y + dy
        py = yt % 2
        for px in (0, 1):
            if (px, py) not in cache:
                rgb, al = piece_canvas(pz.astype(np.float32), px, py)
                cache[(px, py)] = net.embed_piece(to_input(rgb)[None].to(dev), torch.from_numpy(al)[None, None].to(dev))[0]
            pe = cache[(px, py)]
            hp, wp = pe.shape[-2:]
            tj = (yt - py) // 2 + (hp - 1)
            if not 0 <= tj < be.shape[-2] + hp - 1:
                continue
            m = correlate(net, be, pe, (tj, tj + 1))[0].float().cpu().numpy()
            i = np.arange(m.shape[0])
            xs = 2 * (i - (wp - 1)) + px
            ok = (xs >= txs[0]) & (xs <= txs[-1])
            prof[k, xs[ok] - txs[0]] = m[i[ok]]
    return txs, prof


def softmax_np(v):
    v = np.where(np.isfinite(v), v, -np.inf)
    e = np.exp(v - v[np.isfinite(v)].max())
    return e / e.sum()


@torch.no_grad()
def predict_prob(nets, bg, pz, y, tta=True, dys=(0, 1, 2)):
    """多个模型 + 可选水平翻转增强的平均概率。返回 (txs, p)，p 是 x 上的概率分布。

    翻转：底图与块图都左右镜像后，真值变成 x' = 280 - pw - x，正好是 txs 数组的逆序。"""
    nets = nets if isinstance(nets, (list, tuple)) else [nets]
    ps = []
    for net in nets:
        txs, prof = predict_profile(net, bg, pz, y, dys)
        ps.append(softmax_np(np.nanmax(prof, 0)))
        if tta:
            _, pf = predict_profile(net, np.ascontiguousarray(bg[:, ::-1]), np.ascontiguousarray(pz[:, ::-1]), y, dys)
            ps.append(softmax_np(np.nanmax(pf, 0))[::-1])
    return txs, np.mean(ps, 0)


# ================= 以下仅供复现训练 =================
def augment(bg, pz, x, yt, rng):
    """bg uint8 (150,280,3)，pz uint8 RGBA，(x, yt) 为块图左上角真值。返回增强后的同名量（float）。"""
    import cv2
    bg = bg.astype(np.float32); pz = pz.astype(np.float32)
    if rng.random() < 0.5:                                   # 水平翻转
        bg = bg[:, ::-1].copy(); pz = pz[:, ::-1].copy(); x = W - pz.shape[1] - x
    dx, dy = rng.randint(-36, 36), rng.randint(-10, 10)      # 底图平移，边缘复制
    if dx or dy:
        M = np.float32([[1, 0, dx], [0, 1, dy]])
        bg = cv2.warpAffine(bg, M, (W, H), flags=cv2.INTER_NEAREST, borderMode=cv2.BORDER_REPLICATE)
        x += dx; yt += dy
    gain = rng.uniform(0.8, 1.2); bias = rng.uniform(-18, 18)
    tint = np.array([rng.uniform(0.94, 1.06) for _ in range(3)], np.float32)
    def photo(im, g, b):
        return np.clip((im - 127.5) * g + 127.5 + b, 0, 255)
    bg = photo(bg * tint, gain * rng.uniform(0.97, 1.03), bias + rng.uniform(-3, 3))
    pz[:, :, :3] = photo(pz[:, :, :3] * tint, gain * rng.uniform(0.97, 1.03), bias + rng.uniform(-3, 3))
    if rng.random() < 0.5:                                   # 随机干扰图形（模仿底图上的色块/线）
        col = rng.choice([(20, 80, 180), (220, 80, 60), (200, 200, 200), (140, 30, 30)])
        if rng.random() < 0.5:
            s = rng.randint(6, 16); cx, cy = rng.randint(0, W - s), rng.randint(0, H - s)
            cv2.rectangle(bg, (cx, cy), (cx + s, cy + s), col, -1)
        else:
            p1 = (rng.randint(0, W), rng.randint(0, H)); p2 = (rng.randint(0, W), rng.randint(0, H))
            cv2.line(bg, p1, p2, col, rng.randint(1, 2), cv2.LINE_AA)
    return bg, pz, x, yt


def make_sample(bg, pz, x, yt):
    px, py = x % 2, yt % 2
    rgb, al = piece_canvas(pz, px, py)
    hp, wp = rgb.shape[0] // 2, rgb.shape[1] // 2
    ti = (x - px) // 2 + (wp - 1)
    tj = (yt - py) // 2 + (hp - 1)
    return to_input(bg), to_input(rgb), torch.from_numpy(al)[None], (hp, wp), (ti, tj)


def batch_forward(net, items, device=DEV):
    bgs = torch.stack([it[0] for it in items]).to(device)
    mh = max(it[1].shape[1] for it in items); mw = max(it[1].shape[2] for it in items)
    pzs = torch.zeros(len(items), 3, mh, mw); als = torch.zeros(len(items), 1, mh // 2, mw // 2)
    for k, it in enumerate(items):
        _, p, a, _, _ = it
        pzs[k, :, :p.shape[1], :p.shape[2]] = p
        als[k, :, :a.shape[1], :a.shape[2]] = a
    be = net.embed_bg(bgs)
    pe = net.embed_piece(pzs.to(device), als.to(device))
    maps = []
    Hb = be.shape[-2]
    for k, it in enumerate(items):
        hp, wp = it[3]; ti, tj = it[4]
        full = Hb + hp - 1
        j0, j1 = max(tj - BAND, 0), min(tj + BAND + 1, full)
        if not (0 <= tj < full):
            j0, j1 = 0, min(2 * BAND + 1, full)
        maps.append((correlate(net, be[k], pe[k, :, :hp, :wp], (j0, j1)), tj - j0))
    return maps


def loss_fn(maps, items, sigma=1.0):
    total = 0.0
    for (m, tj), it in zip(maps, items):
        ti = it[4][0]
        Hm, Wm = m.shape
        if not (0 <= ti < Wm and 0 <= tj < Hm):
            continue
        xs = torch.arange(Wm, device=m.device, dtype=torch.float32)
        tgt = torch.exp(-(xs - ti) ** 2 / (2 * sigma ** 2)); tgt = tgt / tgt.sum()
        l_row = -(tgt * F.log_softmax(m[tj], 0)).sum()
        l_all = -F.log_softmax(m.reshape(-1), 0)[tj * Wm + ti]
        total = total + l_row + 0.5 * l_all
    return total / len(maps)


def train(net, data, epochs=60, bs=8, lr=1e-3, lr_trunk=1e-4, seed=0, device=DEV, log=None):
    """data: [(bg uint8, pz uint8 RGBA, x, yt)]，yt = y_coordinate + 1。"""
    rng = random.Random(seed)
    trunk_params = (list(net.stem.parameters()) + list(net.layer1.parameters())
                    + list(net.layer2.parameters()) + list(net.layer3.parameters()))
    head_params = list(net.bg_head.parameters()) + list(net.pz_head.parameters()) + [net.log_scale]
    opt = torch.optim.AdamW([{"params": head_params, "lr": lr}, {"params": trunk_params, "lr": lr_trunk}], weight_decay=1e-4)
    steps = epochs * math.ceil(len(data) / bs)
    # 预热占 10%；总步数很少（试跑）时保证预热至少 2 步，再少就不调度，否则 OneCycle 会除零。
    sched = None
    if steps >= 4:
        sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=[lr, lr_trunk], total_steps=steps,
                                                    pct_start=max(0.1, 2.0 / steps))
    net.to(device).train()
    for ep in range(epochs):
        order = list(range(len(data))); rng.shuffle(order)
        tot = n = 0
        for b in range(0, len(order), bs):
            items = [make_sample(*augment(*data[k], rng)) for k in order[b:b + bs]]
            loss = loss_fn(batch_forward(net, items, device), items)
            opt.zero_grad(); loss.backward(); opt.step()
            if sched is not None:
                sched.step()
            tot += float(loss.detach()); n += 1
        if log and (ep % 10 == 9 or ep == epochs - 1):
            log(f"  epoch {ep + 1}/{epochs} loss {tot / n:.3f}")
    return net.eval()
