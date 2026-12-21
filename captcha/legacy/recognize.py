"""第二步：模型检测缺口，再用六参数曲线求手柄位移。两代走同一路径。"""
import base64
import math
import os
import tempfile
from pathlib import Path

# 模型库的缓存放临时目录，不和本项目的业务文件混在一起。
_CACHE_DIR = Path(tempfile.gettempdir()) / "verify_bundle_cache"
os.environ.setdefault("YOLO_CONFIG_DIR", str(_CACHE_DIR / "yolo"))
os.environ.setdefault("MPLCONFIGDIR", str(_CACHE_DIR / "matplotlib"))
os.environ.setdefault("XDG_CACHE_HOME", str(_CACHE_DIR))

import cv2
import numpy as np
import torch
from ultralytics import YOLO

from .slider_geometry import position


def load_model(model_path):
    if not Path(model_path).is_file():
        raise FileNotFoundError("模型不存在：" + str(model_path))
    torch.set_num_threads(4)
    model = YOLO(str(model_path))
    # 在获取验证码前预热，避免首次加载占用本次挑战的有效时间。
    model.predict(np.zeros((150, 280, 3), dtype=np.uint8), device="cpu", verbose=False)
    return model


def decode_image(text):
    if "," in text:
        text = text.split(",", 1)[1]
    raw = base64.b64decode(text)
    image = cv2.imdecode(np.frombuffer(raw, dtype=np.uint8), cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("验证码图片解码失败")
    return image


def recognize_captcha(model, captcha):
    body = captcha["captcha_body"]
    args = body["args"]
    if len(args) != 6:
        raise ValueError("需要 6 个 args，不转换旧参数格式")
    background = decode_image(body["bg_img"])
    puzzle = decode_image(body["puzzle_img"])

    # 模型使用图片像素，运动公式使用 280×150 的逻辑画布。
    scale_x = 280 / background.shape[1]
    scale_y = 150 / background.shape[0]
    puzzle_width = puzzle.shape[1] * scale_x
    puzzle_height = puzzle.shape[0] * scale_y
    boxes = model(background, device="cpu", verbose=False)[0].boxes.data.tolist()
    if not boxes:
        print("模型没有识别出目标，captcha_type=" + str(captcha["captcha_type"]))
        return None

    curve = []
    for distance in range(237):
        x, y, angle = position(distance, args)
        curve.append((x, y, angle, distance))

    candidates = []
    best = None
    for box in boxes:
        x1, y1, x2, y2, confidence, class_id = box
        center_x = (x1 + x2) / 2 * scale_x
        center_y = (y1 + y2) / 2 * scale_y
        closest_error = float("inf")
        candidate = None
        for x, y, angle, distance in curve:
            piece_center_x = x + puzzle_width / 2
            piece_center_y = y + puzzle_height / 2
            error = math.sqrt((center_x - piece_center_x) ** 2 + (center_y - piece_center_y) ** 2)
            if error < closest_error:
                closest_error = error
                candidate = {
                    "handle_distance": distance,
                    "piece_position": [x, y],
                    "angle": angle,
                    "target_box": [x1, y1, x2, y2],
                    "confidence": confidence,
                    "center_error": error,
                }
        candidates.append(candidate)

        # 先选曲线距离小的缺口，距离相同再选置信度高的。
        if best is None or candidate["center_error"] < best["center_error"]:
            best = candidate
        elif candidate["center_error"] == best["center_error"]:
            if candidate["confidence"] > best["confidence"]:
                best = candidate

    result = dict(best)
    result["candidates"] = candidates
    return result
