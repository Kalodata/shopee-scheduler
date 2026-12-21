# 三代模型运行包

这里保留用户提供的 `verify/recognize_type11` 推理代码：网络结构、特征投票、块图题库和坐标规则未改动。训练权重统一从 `captcha/config.py` 的 `TYPE11_MODEL` 读取，当前为 `captcha/models/type11/type11.pt`；模型已含主干权重，运行时不下载额外权重。

业务入口为 `captcha.recognize.locate_piece(captcha)`，返回 `PieceTarget`：整块图片相对280×150底图的左上角 `x/y`、块图尺寸和置信度。它不是滑块手柄位移，三代不需要 `args` 曲线。

`captcha.main.run` 已接入三代纯算：二维轨迹、独立PC698明文结构、加密和提交。模型标记为 `low` 时在提交前停止，可换图重试；原模型输出和权重没有因验收结果而修改。

识别接口可调用 `identify_payload(bg_img, 11, puzzle_img=..., y_coordinate=...)`。`recognize_payload` 仍是5/10的单一手柄位移接口。

SDK静态环境探针保留已观察基线；完整浏览器指纹没有在此包重建。当前仅启用已核对的PC698三代结构，其他PC修订与H5三代会在提交前停止。

`All-NaN slice encountered` 告警已修复：按列检查候选有效性，只对至少包含一个有效值的列取最大值；无效列仍保留NaN，整项不可用时仍返回None。四个保存样本的新旧完整识别输出相同，修复后没有RuntimeWarning，27项离线测试通过。此次未发送线上请求；历史线上验收报告保留修复前源码哈希，[本次离线验证](../../../tests/fixtures/captcha_type11_nan_profile_validation.json)单独记录当前版本。
