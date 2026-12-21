"""第 10 代题库匹配：返回保存的 n/x，由 type10 按当前 args 选择距离算法。"""
import base64
import hashlib
import io
import json
import pickle
from pathlib import Path

import redis
from loguru import logger

import numpy as np
from PIL import Image
import torch
from torchvision import models, transforms
from torch.nn import functional as F
import imagehash

from captcha import config


def load_question_bank(bank_path: str | Path, model_path: str | Path) -> dict:
    with open(bank_path, "rb") as file:
        records = pickle.load(file)
    if not records:
        raise ValueError("二代题库为空：" + str(bank_path))

    md5_map = {}
    features = []
    for record in records:
        if isinstance(record["n"], bool) or not isinstance(record["n"], int) \
                or not 0 <= record["n"] <= 236:
            raise ValueError("题库 n 必须是 0 到 236 的整数手柄位移")
        md5_map[record["md5"]] = record
        features.append(record["feature"])
    matrix = np.stack(features)
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    matrix = matrix / (norms + 1e-10)

    if not Path(model_path).is_file():
        raise FileNotFoundError("二代 ResNet 权重不存在：" + str(model_path))
    device = "cuda" if torch.cuda.is_available() else "cpu"
    torch.set_num_threads(4)
    model = models.resnet18(weights=None)
    weights = torch.load(model_path, map_location="cpu", weights_only=True)
    model.load_state_dict(weights)
    # 去掉分类层，保留与原推理脚本相同的 512 维图像特征。
    model.fc = torch.nn.Identity()
    model = model.to(device)
    model.eval()
    preprocess = transforms.Compose([
        transforms.Resize((224, 224)),
        transforms.ToTensor(),
        transforms.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
    ])
    with torch.no_grad():
        model(torch.zeros((1, 3, 224, 224), device=device))

    logger.info("二代题库已载入：{}条，文件={}",len(records),Path(bank_path).resolve())

    return {"records": records, "md5_map": md5_map, "features": matrix,
            "model": model, "preprocess": preprocess, "device": device}


def recognize_type10(bank: dict, captcha: dict, threshold: float = 0.5) -> dict | None:
    image_base64 = captcha["captcha_body"]["bg_img"]
    if "," in image_base64:
        image_base64 = image_base64.split(",", 1)[1]
    image_data = base64.b64decode(image_base64)
    image_md5 = hashlib.md5(image_data).hexdigest()

    if image_md5 in bank["md5_map"]:
        record = bank["md5_map"][image_md5]
        match_type = "exact_md5"
        error = 0.0
    else:
        image = Image.open(io.BytesIO(image_data)).convert("RGB")
        tensor = bank["preprocess"](image).unsqueeze(0).to(bank["device"])
        with torch.no_grad():
            feature = bank["model"](tensor).squeeze(0)
            feature = F.normalize(feature, p=2, dim=0).cpu().numpy()
        distances = np.linalg.norm(bank["features"] - feature, axis=1)
        index = int(np.argmin(distances))
        error = float(distances[index])
        if error < threshold:
            record = bank["records"][index]
            match_type = "fuzzy_resnet"
        else:
            logger.debug("验证码题库未匹配，最小特征距离：{}", error)
            return None

    # 这里仅返回历史记录；五参数题不能直接复用旧 n，需要用当前曲线反算 x。
    return {"handle_distance": record["n"], "recorded_x": record.get("x"),
            "recorded_args": record.get("args"),
            "match_type": match_type, "match_error": error}


def calc_phash(base64_img: str) -> str | None:
    try:
        if "," in base64_img:
            base64_img = base64_img.split(",")[1]
        image_data = base64.b64decode(base64_img)
        img = Image.open(io.BytesIO(image_data)).convert('RGB')
        return str(imagehash.phash(img))
    except Exception as error:
        logger.error("Base64 解码失败: {}", error)
        return None


def calc_distance(track: dict) -> float | None:
    """轨迹首尾水平位移，即 SDK 提交的拖拽答案。

    必须同时有 down 和 up：轨迹可能只录到 move/up（按下事件丢失），
    此时首尾差没有意义；旧实现返回 0，会让协议拖 0px 后必然验证失败。
    """
    track_points = track.get('track') or []
    down = None
    up = None
    for point in track_points:
        if point.get('type') == 'down':
            down = point
        elif point.get('type') == 'up':
            up = point
    if down is None or up is None:
        return None
    return up['x'] - down['x']


def find_similar_hash(server_redis, redis_key: str, new_hash: str,
                      threshold: int = 5) -> str | None:
    keys = server_redis.hkeys(redis_key)
    new_hash_obj = imagehash.hex_to_hash(new_hash)
    for old_hash in keys:
        try:
            old_hash_obj = imagehash.hex_to_hash(old_hash)
            if old_hash_obj - new_hash_obj <= threshold:
                return old_hash
        except Exception:
            continue
    return None


def _load_track(server_redis, redis_key: str, img_hash: str) -> tuple[str | None, dict | None]:
    """先精确命中图片 hash，再按汉明距离≤5 近似命中；返回 (field, track) 或 (None, None)。"""
    raw = server_redis.hget(redis_key, img_hash)
    find_key = img_hash
    if raw is None:
        find_key = find_similar_hash(server_redis, redis_key, img_hash)
        if not find_key:
            return None, None
        raw = server_redis.hget(redis_key, find_key)
        if raw is None:
            return None, None
    try:
        return find_key, json.loads(raw)
    except (TypeError, ValueError):
        logger.warning("hash {} 的轨迹不是合法 JSON，丢弃", find_key)
        return None, None


def recognize_type10_redist(captcha: dict) -> dict | None:
    """按背景图 pHash 命中历史轨迹，返回该轨迹的手柄位移。

    轨迹里的 x 是录制页面上的鼠标坐标，up.x - down.x 是历史手柄位移。
    是否能复用由 type10 按本次 args 决定；五参数路径不会调用这个旧距离库。
    """
    image_base64 = captcha["captcha_body"]["bg_img"]
    img_hash = calc_phash(image_base64)
    if img_hash is None:
        return None
    logger.debug("图片hash: {}", img_hash)

    with redis.Redis(
        host=config.REDIS_TRACK_HOST,
        port=config.REDIS_TRACK_PORT,
        db=config.REDIS_TRACK_DB,
        password=config.REDIS_TRACK_PASSWORD,
        decode_responses=True,
        socket_connect_timeout=config.REDIS_TRACK_TIMEOUT,
        socket_timeout=config.REDIS_TRACK_TIMEOUT,
    ) as server_redis:
        find_key, track_data = _load_track(server_redis, config.REDIS_TRACK_KEY, img_hash)

    if find_key is None:
        logger.warning("题库未命中图片hash: {}", img_hash)
        return None
    distance = calc_distance(track_data)
    if distance is None:
        logger.warning("命中hash {}，但轨迹缺少 down/up，丢弃该轨迹", find_key)
        return None
    if distance <= 0:
        logger.warning("命中hash {}，轨迹位移 {} 非法，丢弃该轨迹", find_key, distance)
        return None
    logger.info("命中hash {}，滑动距离: {}", find_key, distance)
    return {"handle_distance": distance, "match_type": "redis_hash"}
