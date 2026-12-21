"""SDK module 4948 的受信任事件计数：对象身份去重，严格判断 boolean。

输入是收集器实际见到的原始鼠标事件，不是已限频/截断的 keyframes。
同一 Python 事件 dict 代表同一 JS 事件对象；值相同的不同 dict 不能合并。
"""


def trust_counts(events):
    counts = {'trusted': 0, 'nonTrusted': 0, 'missing': 0}
    seen = {}
    for event in events:
        if event is None:
            continue
        if not isinstance(event, dict):
            raise ValueError('事件输入必须是 dict 或 None')
        identity = id(event)
        if identity in seen:
            continue
        seen[identity] = event
        trusted = event.get('isTrusted')
        # 原 JS 对 1/0、字符串、null、undefined 均归 missing，不做 truthy 转换。
        label = 'trusted' if trusted is True else 'nonTrusted' if trusted is False else 'missing'
        counts[label] += 1
    return counts


def encode_fps_samples(samples):
    """collect2145/a1 的固定参数 42 插值（原 VM PC73821..74021）。

    把原始 n 个整数采样复制后，在 i=min(42,n-1) 插入 (sample[i-1] ^ i)+1。
    少于 2 个样本时不插入。常见 n=10，所以输出第 10 项不是独立 FPS。
    """
    values = list(samples)
    if any(type(v) is not int or not -(1 << 31) <= v < (1 << 31) for v in values):
        raise ValueError('原始帧率采样必须是 int32')
    if len(values) >= 2:
        index = min(42, len(values) - 1)
        values.insert(index, (values[index - 1] ^ index) + 1)
    return values
