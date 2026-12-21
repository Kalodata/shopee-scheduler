"""
Shopee Captcha VMP — case 1 非VMP部分 Python还原

还原链路:
  i = await collect结果 (VMP产出的Uint8Array)
  i = tP(i, Al(u))      — 逐字节XOR aesKey
  i = s(i)               — AES-128 ECB加密(固定S-box/round keys)
  o = VE(Al(r), Al(a), i) — concat [randomStr字节 + encryptKey字节 + 加密数据]
  return {body: o, payloadLen: len(i)}

用法:
  python case1_verify.py

需要输入:
  - collect_data: VMP产出的原始字节数组 (f.l()的返回值)
  - aes_key: 16字符随机字符串
  - random_string: 6-12字符随机字符串
  - encrypt_key_value: Gt(aesKey)的结果
"""
import json, sys, struct, os
sys.stdout.reconfigure(encoding='utf-8')

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

# 加载AES常量表
tables = json.load(open(os.path.join(SCRIPT_DIR, 'data', 'aes_tables.json'), 'r'))
U_TABLE = tables['u']   # 11个子数组, 每个4个int32 = round keys
I_TABLE = tables['i']   # 5个子数组, 每个256个int32 = T-tables + S-box


def to_signed32(n):
    """JS的位运算是有符号32位"""
    n = n & 0xFFFFFFFF
    if n >= 0x80000000:
        n -= 0x100000000
    return n


def to_unsigned(n):
    return n & 0xFFFFFFFF


# Al() = function i(n): 字符串→Uint8Array
def Al(s):
    return list(s.encode('latin-1') if isinstance(s, str) else s)


# tP() = function f(n, e): Uint8Array XOR Uint8Array
def tP(n, e):
    if len(n) == 0:
        return []
    if len(n) < len(e):
        raise ValueError(f"tP: n({len(n)}) < e({len(e)})")
    result = [0] * len(n)
    for a in range(len(n)):
        u = e[a % len(e)]
        result[a] = n[a] ^ u
    return result


# s() = AES-128 ECB加密 (固定round keys)
def s_encrypt(n):
    """
    AES-128 ECB with hardcoded round keys.
    Input: byte array
    Output: encrypted bytes + 4-byte length suffix
    """
    a = list(n)  # copy
    u = U_TABLE  # round keys (11 x 4)
    i = I_TABLE  # T-tables (4 x 256) + S-box (1 x 256)
    o = []

    # Process 16-byte blocks
    num_blocks = (len(a) + 15) // 16
    for block_s in range(num_blocks):
        f = a[16 * block_s: 16 * block_s + 16]
        # Pad if needed
        while len(f) < 16:
            f.append(0)

        h = [0, 0, 0, 0]
        p = u  # round keys

        # Initial round: pack bytes to 4 x int32 and XOR with round key 0
        for d in range(4):
            h[d] = (f[d << 2] << 24) | (f[1 + (d << 2)] << 16) | (f[2 + (d << 2)] << 8) | f[3 + (d << 2)]
            h[d] = to_signed32(h[d])
            h[d] = to_signed32(h[d] ^ p[0][d])

        # 9 main rounds (w = 1..9)
        v = i  # T-tables
        for w in range(1, 10):
            l = [0, 0, 0, 0]
            for d in range(4):
                l[d] = to_signed32(
                    v[0][to_unsigned(h[d]) >> 24 & 255] ^
                    v[1][to_unsigned(h[(d + 1) & 3]) >> 16 & 255] ^
                    v[2][to_unsigned(h[(d + 2) & 3]) >> 8 & 255] ^
                    v[3][to_unsigned(h[(d + 3) & 3]) & 255] ^
                    p[w][d]
                )
            h = l[:]

        # Final round (uses S-box v[4] instead of T-tables)
        m = []
        D = v[4]  # S-box
        for d in range(4):
            y = p[10][d]
            m.append(255 & (D[to_unsigned(h[d]) >> 24 & 255] ^ (to_unsigned(y) >> 24)))
            m.append(255 & (D[to_unsigned(h[(d + 1) & 3]) >> 16 & 255] ^ (to_unsigned(y) >> 16)))
            m.append(255 & (D[to_unsigned(h[(d + 2) & 3]) >> 8 & 255] ^ (to_unsigned(y) >> 8)))
            m.append(255 & (D[to_unsigned(h[(d + 3) & 3]) & 255] ^ to_unsigned(y)))

        o.extend(m)

    # Append original length as 4 big-endian bytes
    t = len(a)
    length_bytes = [(t >> 24) & 255, (t >> 16) & 255, (t >> 8) & 255, t & 255]

    return o + length_bytes


# VE() = function h(): concat多个Uint8Array
def VE(*arrays):
    result = []
    for arr in arrays:
        result.extend(arr)
    return result


# SM() = function s(): Uint8Array→字符串 (fromCharCode)
def SM(byte_array):
    return ''.join(chr(b) for b in byte_array)


def case1_process(collect_data, aes_key, random_string, encrypt_key_value):
    """
    还原 case 1 完整流程

    Args:
        collect_data: list[int] - VMP f.l()的返回值 (原始collect字节数组)
        aes_key: str - 16字符AES密码
        random_string: str - 6-12字符随机字符串
        encrypt_key_value: str - Gt(aesKey)的结果

    Returns:
        dict with body (list[int]) and payloadLen (int)
    """
    print(f"输入:")
    print(f"  collect_data: {len(collect_data)} 字节")
    print(f"  aes_key: '{aes_key}' ({len(aes_key)}字符)")
    print(f"  random_string: '{random_string}' ({len(random_string)}字符)")
    print(f"  encrypt_key_value: {len(encrypt_key_value)} bytes")

    # Step 1: i = tP(i, Al(u)) — XOR with aesKey bytes
    i = list(collect_data)
    al_u = Al(aes_key)
    print(f"\n[Step 1] tP(i, Al(aesKey))")
    print(f"  aesKey bytes: {al_u}")
    i = tP(i, al_u)
    print(f"  XOR后 i: 前20字节={i[:20]}")

    # Step 2: i = s(i) — AES-128 ECB加密
    print(f"\n[Step 2] s(i) — AES加密")
    i = s_encrypt(i)
    print(f"  加密后 i: {len(i)} 字节, 前20={i[:20]}")

    # Step 3: o = VE(Al(r), Al(a), i) — concat
    al_r = Al(random_string)
    al_a = Al(encrypt_key_value)
    print(f"\n[Step 3] VE(Al(r), Al(a), i)")
    print(f"  Al(randomString): {al_r} ({len(al_r)}B)")
    print(f"  Al(encryptKeyValue): {al_a[:20]}... ({len(al_a)}B)")
    o = VE(al_r, al_a, i)
    print(f"  body: {len(o)} 字节, 前20={o[:20]}")

    payload_len = len(i)
    print(f"\n结果:")
    print(f"  body: {len(o)} 字节")
    print(f"  payloadLen: {payload_len}")

    # Base64编码方便对比
    import base64
    body_b64 = base64.b64encode(bytes(o)).decode()
    print(f"  body base64({len(body_b64)}字符): {body_b64[:80]}...")
    print(f"  body base64末尾: ...{body_b64[-40:]}")

    # SM(body) = fromCharCode → 再base64就是security_data的payload部分
    body_str = SM(o)
    sm_b64 = base64.b64encode(body_str.encode('latin-1')).decode()
    print(f"\n  SM(body) base64({len(sm_b64)}字符): {sm_b64[:80]}...")

    return {'body': o, 'payloadLen': payload_len, 'body_b64': body_b64}




def parse_dict_to_list(d):
    """将 {"0": 31, "1": 139, ...} 转为 [31, 139, ...]"""
    if isinstance(d, list):
        return d
    max_idx = max(int(k) for k in d.keys())
    return [d.get(str(i), d.get(i, 0)) for i in range(max_idx + 1)]


if __name__ == '__main__':
    import os
    
    print("=" * 60)
    print("Case 1 非VMP还原验证")
    print("=" * 60)

    # 从 case1_input.json 加载
    # 在浏览器断点处执行:
    #   copy(JSON.stringify({u: u, r: r, a: Array.from(new Uint8Array([...].map(c=>c.charCodeAt(0)))), i: i}))
    # 保存为 case1_input.json
    
    input_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'case1_input.json')
    
    if os.path.exists(input_file):
        data = json.load(open(input_file, 'r', encoding='utf-8'))
        
        aes_key = data['u']
        random_str = data['r']
        
        # collect_data: 可能是字典或数组
        collect_data = parse_dict_to_list(data['i'])
        
        # encrypt_key: 可能是字符串或字典/数组
        a = data['a']
        if isinstance(a, (dict, list)):
            a_bytes = parse_dict_to_list(a) if isinstance(a, dict) else a
            encrypt_key = ''.join(chr(b) for b in a_bytes)
        else:
            encrypt_key = a


        #控制台输出   btoa(String.fromCharCode.apply(null, new Uint8Array(o)))
        result = case1_process(collect_data, aes_key, random_str, encrypt_key)
        print(result)
    else:
        print(f"请将数据保存到 {input_file}")
        print()
        print("获取方法: 在case 1断点处执行:")
        print('  copy(JSON.stringify({u:u, r:r, a:a, i:i}))')
        print("粘贴保存为 case1_input.json")
