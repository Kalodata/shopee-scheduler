"""只读解释Shopee Indonesia 3.70.28的槽5 sdk_bitmap。

仅适用于已分析的libshpssdk.so，SHA256：
687e7200b2e43142754f0e277f2c5decdd34e45e5fb8b83ab7938806734b27f3。
含义来自已验证的位图写入链；不是Android通用标志，也不是风险评分。
"""
import sys

BIT_MEANINGS = {
    6: "VPN接口相关采集文本非空",
    7: "网络描述非空且不等于单独的vpn，可能包含代理描述；不能仅据此认定HTTPS抓包",
    8: "ADB相关条件：adbd状态为running，或adb_enabled等于1",
    12: "类查找/异常相关执行链置位；完整环境语义未恢复，不能泛称Frida/Xposed检测",
    22: "cacheDir上级路径canRead采集结果为true，不表示所有目录都可读",
    23: "injectso相关采集流程的setter置位；不等于已确认发现注入",
    63: "process_type采集流程的setter置位；不是严重风险等级",
}


def explain_bitmap(value: str) -> list[dict]:
    """返回所有置位；未知位保留为未知，不修改位图或设备状态。"""
    raw = bytes.fromhex(value)
    if len(raw) != 8:
        raise ValueError("sdk_bitmap需要8字节，即16个hex字符，例如c001800000000080")

    bitmap = int.from_bytes(raw, "little")
    return [
        {
            "bit": bit,
            "byte_index": bit // 8,
            "bit_in_byte": bit % 8,
            "meaning": BIT_MEANINGS.get(bit, "该位的环境触发含义尚未确认"),
        }
        for bit in range(64)
        if bitmap & (1 << bit)
    ]


if __name__ == "__main__":
    value = sys.argv[1] if len(sys.argv) > 1 else "c001800000000080"
    rows = explain_bitmap(value)
    print("置位编号：", [row["bit"] for row in rows])
    for row in rows:
        print(f"bit{row['bit']}（字节{row['byte_index']}的bit{row['bit_in_byte']}）：{row['meaning']}")
    print("注意：这是SDK累计OR状态，不代表当前开关状态；bit编号也不是明文槽号。")
