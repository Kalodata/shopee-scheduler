# 识别模型与代数的对应关系

文件名固定，更新模型时直接覆盖同名文件，不需要改源码。

| 文件 | 使用方 | 作用 | 当前来源 |
|---|---|---|---|
| `type5/model.pt` | `captcha/recognize/type5.py` | 第 5 代滑块：YOLO 检测缺口 | 原 `shopee_10000.pt` |
| `type10/question_bank_05_28(4).pkl` | `captcha/recognize/type10.py` | 第 10 代：MD5 精确命中 + 特征题库 | 原 `question_bank_05_28.pkl` |
| `type10/model.pth` | `captcha/recognize/type10.py` | 第 10 代：ResNet18 特征提取（MD5 未命中时模糊匹配） | 原 `resnet18-f37072fd.pth` |

- 路径常量在 `captcha/config.py`：`TYPE5_YOLO_MODEL` / `TYPE10_QUESTION_BANK` / `TYPE10_RESNET_MODEL`。
- 只有识别入口分派到对应代数时才会加载；第 11 代暂不支持。
- 第 10 代先按背景图 MD5 精确命中；未命中时用 ResNet18 提 512 维特征，与题库特征做 L2 距离匹配，阈值为 `TYPE10_QUESTION_BANK_THRESHOLD`。
- 新增代数时同样建 `models/typeN/` 目录，并在 `recognize/typeN.py` 里加载。
