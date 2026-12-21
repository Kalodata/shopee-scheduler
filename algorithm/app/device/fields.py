"""设备加密明文的字段级运算。输入必须来自采集，示范值不作为默认值。

包含 ID 3.70.28 及已在 BR 3.85.37 独立复核的字段运算，适配范围以函数及证据为准。
不负责读取宿主环境，不生成缺失的设备输入。
新增设备注册字段按同样的 `fieldNNN(...)` 形式加在本文件；
密码原语在 algorithm.ciphers，缓存封装在 uuid_cache.py。
"""

from __future__ import annotations

import hashlib
import json
import math
import stat
import struct
import zlib
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from decimal import Decimal
from zoneinfo import ZoneInfo

from algorithm.app.device.ids import uuid_from_seed
from algorithm.ciphers.primitives import float32, salt_mask
from algorithm.ciphers.xxhash import xxhash64 as xxh64

def field120_names(configured_names: Sequence[str]) -> list[str]:
    """本版本checkClasses原顺序/重复照留，7个原生补充类仅在尚未出现时追加。"""
    names = list(configured_names)
    for name in [
        'me/weishu/exposed/ExposedBridge',
        'com/bug/load/ProxyApplication',
        'de/robv/android/xposed/XposedBridge',
        'android/os/VmosForkAppManager',
        'com/vmos/server/VmosManager',
        'com/x8zs/mta/IMtaManager',
        'com/shopee/foody/driver/PingService',
    ]:
        if name not in names:
            names.append(name)
    return names

def field120(class_names: Sequence[str], visible_classes: Iterable[str]) -> list[str]:
    """已组成的探测名单→FindClass成功项；按原顺序，保留重复，不查方法或做哈希。

    class_names是原收集器实际使用的名单，含配置与原生补充项；不在此猜默认名单。
    visible_classes必须来自SDK所在线程/类加载器的实际JNI查类结果。
    原2c686c跳过含ASCII点号的名字；斜杠名不做规范化。
    此处重建结果数组，不实现Android类加载器或捕获JNI异常。
    """
    visible = set(visible_classes)
    return [name for name in class_names if '.' not in name and name in visible]

def field199(stat_buffer: bytes) -> str:
    """自身APK的ARM64 stat.st_uid/st_gid；两个uint32，十进制以冒号连接。"""
    uid, gid = struct.unpack_from('<II', stat_buffer, 24)
    return f'{uid}:{gid}'

def field200(attribute_bytes: bytes | None) -> str | None:
    """security.selinux返回后取C字符串，再按原缓存isspace规则裁两端；空则不提交。"""
    if attribute_bytes is None:
        return None
    value = attribute_bytes.split(b'\0', 1)[0].strip(b' \t\n\r\v\f').decode('utf-8')
    return value or None

def field224(raw: bytes | None) -> str | None:
    """attr/prev首个fgets块（最多4094字节）；首LF/NUL结束，再由缓存裁ASCII空白。

    原getter保留首行空白，373a80缓存写入调用193268→isspace裁剪。
    行内空白不改；不是Unicode str.strip；空结果不提交224。
    """
    if raw is None:
        return None
    return field200(raw[:4094].split(b'\n', 1)[0])

def field230_252_253(utsname: bytes) -> tuple[str | None, str | None, str | None]:
    """uname结构中的machine/release/version；当前ARM64 ABI每项65字节。"""
    if len(utsname) < 325:
        raise ValueError('incomplete utsname buffer')
    return tuple(field200(utsname[offset:offset + 65])
                 for offset in (260, 130, 195))

def field292(raw: bytes | None) -> list[bytes] | None:
    """/proc/self/mountinfo：跳过空行，每行前80字节，前201项。

    None表示open失败且字段不提交；空文件得到[]。返回字节，原SO会截断
    UTF-8字符且直接写入JSON；不能用替换字符假装保存了原字节。
    首行预读后直接进入处理；后续仅处理LF结束的行。因此只有一行且没有LF
    时仍保留；多行文件的未完成末行丢弃。
    """
    if raw is None:
        return None
    lines = raw.split(b'\n')
    completed = lines if len(lines) == 1 else lines[:-1]
    return [line[:80] for line in completed if line][:201]

def field191(names: Iterable[str], configuration: Sequence[str]) -> int:
    """原DEX shl-long/or-long：配置首index，移位数&63，最终signed long。"""
    mask = 0
    for name in names:
        if name and name in configuration:
            mask |= 1 << (configuration.index(name) & 63)
    return mask - (1 << 64) if mask >= (1 << 63) else mask

def field193(packages: Iterable[str], configuration: Sequence[str]) -> int:
    """InputMethod包名去空、保序去重，前10项；同样使用Java long位图。"""
    selected = list(dict.fromkeys(p for p in packages if p))[:10]
    return field191(selected, configuration)

def field142_ps(ps_output: str, uid_prefix: str,
                existing_data_packages: Iterable[str]) -> bool:
    """原DEX：ps首列严格等于uid前缀，末个空格后的包目录存在，去重>1。"""
    if not uid_prefix:
        return False
    existing_data_packages = set(existing_data_packages)
    matched = set()
    for line in ps_output.split('\n'):
        first_space = max(line.find(' '), 0)
        package = line[line.rfind(' ') + 1:]
        if line[:first_space] == uid_prefix and package in existing_data_packages:
            matched.add(package)
    return len(matched) > 1

def field142_fd(sdk: int, data_dir: str, link_target: str | None,
                readable_paths: Iterable[str]) -> bool:
    """sz_test的fd反查：异常返回false；basename不符，或replace后路径可读则true。

    readable_paths必须是App身份实际canRead成功的路径；不推断宿主权限。
    原逻辑String.replace会替换路径中所有sz_test，不做路径规范化。
    """
    if sdk < 26 or not data_dir or link_target is None or '/' not in link_target:
        return False
    if link_target[link_target.rfind('/'):] != '/sz_test':
        return True
    return link_target.replace('sz_test', '..') in readable_paths

def field24(sensors: Sequence[tuple[str, int]]) -> list[str]:
    """原vendor分组/字节排序；类型保序保留重复；拼串后仅ASCII小写。"""
    groups = {}
    for vendor, kind in sensors:
        groups.setdefault(vendor, []).append(str(kind))
    return [(vendor + ',' + ','.join(groups[vendor])).encode().lower().decode()
            for vendor in sorted(groups, key=lambda s: s.encode())]

def field35(total_bytes: int, available_bytes: int) -> str:
    """原2b82f0容量档位 + totalMem + (totalMem-availMem)；非负totalMem路径。"""
    if total_bytes < 0:
        raise ValueError('negative totalMem is outside the verified OS input domain')
    mib = total_bytes // 1048576
    bucket = 250 * ((mib + 249) // 250)
    if bucket <= 750:
        label = f'{float32(bucket):.6f}MB'
        for bound, text in [(100, None), (128, '128MB'), (256, '256MB'),
                            (512, '512MB'), (750, '768MB')]:
            if bucket <= bound:
                label = text or label
                break
    else:
        gb = float32(float32(bucket) / 1000.0)
        label = f'{math.ceil(float32(gb + gb)) * 0.5:.6f}GB'
        for bound in [1, 2, 3, 4, 6, 8, 10, 12, 16]:
            if gb <= bound:
                label = f'{bound}GB'
                break
    return f'{label},{total_bytes}B,{total_bytes - available_bytes}B'

def package_record(first_install_ms: int, package_name: str, label: str,
                   version_code: int, version_name: str, last_update_ms: int,
                   apk_inode: str, flags: int) -> str:
    """38/42/144的八列正常记录；APK inode须来自实际Os.stat或原stat文本。"""
    marker = package_name.replace('com.', '-') if package_name.startswith('com.') else package_name
    return ','.join(map(str, [first_install_ms, marker, label.replace(',', ''),
                             version_code, version_name.replace(',', ''),
                             last_update_ms - first_install_ms, apk_inode, int(not flags & 1)]))

def field96(top_activity_packages: Sequence[str]) -> str:
    """getRunningTasks(50)返回顺序；StringBuilder.indexOf子串抑制，最多5项。"""
    text = ''
    count = 0
    for name in top_activity_packages:
        if name and name not in text:
            text += (',' if text else '') + name
            count += 1
            if count == 5:
                break
    return text

def field231(refresh_rates: Sequence[float]) -> str:
    """type1显示器；原生float32一位小数，格式化后保序去重。"""
    return ','.join(dict.fromkeys(f'{float32(rate):.1f}' for rate in refresh_rates))

def field243(sizes: Sequence[tuple[int, int]]) -> list[str]:
    """type1显示器支持模式；尺寸串保序去重。"""
    return list(dict.fromkeys(f'{width},{height}' for width, height in sizes))

def field129(metadata_keys: Sequence[str], excluded_prefixes: Sequence[str],
             excluded_names: Sequence[str]) -> str:
    """按实际keySet数组顺序；名单来自本SO getter，大小写敏感。"""
    return ','.join(key for key in metadata_keys
                    if key not in excluded_names and not key.startswith(tuple(excluded_prefixes)))

def magisk_selinux(property_text: str) -> str:
    """ro.build.selinux原字符串；没有整数解析。"""
    return '1' if property_text and property_text != '0' else '0'

def field117(mapped_paths: Sequence[str], needle: str = 'libshpssdk.so', resolved_path: str = '') -> str:
    """私有maps首匹配优先；无匹配则取原ELF/PLT扫描保存的ctx+0x150路径。

    resolved_path必须是实际解析结果，不能按APK文件名猜完整库路径。
    两路均空返回空串，原报告不提交。优先级已由四组原SO组件输入验证。
    """
    return next((path for path in mapped_paths if needle in path), resolved_path)

def field109(directory_entries: Sequence[tuple[str, int]]) -> list[str]:
    """/data/local/tmp 的readdir输入顺序；只排除./../DT_DIR，最多5项。"""
    result = []
    for name, d_type in directory_entries:
        if name not in ('.', '..') and d_type != 4:
            result.append(name)
            if len(result) == 5:
                break
    return result

def install_directory_token(source_dir: str) -> str:
    """218(Play)/219(GMS)/313(本App)共用原2cac64：路径分段、首个'-'后缀，长度>9。"""
    parts = [part for part in source_dir.split('/') if part]
    if len(parts) not in (4, 5):
        return ''
    directory = parts[2] if len(parts) == 4 else parts[3]
    if '-' not in directory:
        return ''
    token = directory.split('-', 1)[1]
    return token if len(token.encode()) > 9 else ''

def field147(packages: Sequence[tuple[int, int]]) -> str:
    """DEX 4243：每项为(flags, firstInstallTime)，只计成功转换的PackageInfo。"""
    ordinary = rounded = system = 0
    for flags, first_install_ms in packages:
        if flags & 1:
            system += 1
        elif str(first_install_ms).endswith('000'):
            rounded += 1
        else:
            ordinary += 1
    return f'{ordinary}_{rounded}_{system}'

def field207(first: int = 456, second: int = 12, third: int = 18) -> str:
    """三个具名DEX static final int依JNI读取顺序拼接；不推测更高层业务意义。"""
    return f'{first}_{second}_{third}'

U64 = (1 << 64) - 1

MAP_FILTERS = ('/libc.so', '/libbinder.so', '/libutils.so', '/libgui.so',
               '/libandroid_runtime.so', '/libcutils.so')

STAT_PATHS = ('/data/app-lib', '/data/app', '/data/system', '/sdcard/Android', '/sdcard')

TIME_PATHS = ('/sdcard', '/sdcard/Android', '/data/dalvik-cache', '/data/dalvik-cache/arm')

def md5_hex(raw: bytes) -> str:
    """61/182/201 是证书 DER，不是 APK 全文件；其他字段先构造各自输入。"""
    return hashlib.md5(raw).hexdigest()

def field146(risk_token: str, first_install_ms: int) -> str:
    """非空 token；空 token 的正确动作是保留缓存，不生成摘要。"""
    if not risk_token:
        raise ValueError('empty riskToken: do not write sz-time')
    return hashlib.sha1(f'{risk_token}&{first_install_ms}'.encode()).digest()[:16].hex()

def feature_counter_key(feature: str) -> str:
    """153 门控的 SP key；不是最终字段153。"""
    return hashlib.sha1(('count_' + feature).encode()).hexdigest()

def feature_gate(limit: int | None, count: int) -> tuple[bool, int]:
    """返回是否允许及新计数；缺项/-1/非负限额按原门槛，其他负值未提供。"""
    if limit is None:
        return False, count
    if limit == -1:
        return True, count
    if limit < 0 or count < 0:
        raise ValueError('negative non-sentinel limits/counts require native evidence')
    return (True, count + 1) if count < limit else (False, count)

def proc_maps(rows: Sequence[str]) -> list[dict]:
    """保留 /proc/self/maps 顺序；device 输入为十六进制，输出成员为整数。"""
    records = []
    for row in rows:
        parts = row.split(None, 5)
        if len(parts) < 5:
            raise ValueError('incomplete maps row')
        start, end = (int(value, 16) for value in parts[0].split('-'))
        major, minor = (int(value, 16) for value in parts[3].split(':'))
        offset = int(parts[2], 16)
        if start >= end:
            raise ValueError('invalid maps interval')
        records.append(dict(start=start, end=end, permissions=parts[1],
                            file_offset=hex(offset) if offset else '0',
                            device=dict(major=major, minor=minor), inode=int(parts[4]),
                            path=parts[5] if len(parts) == 6 else ''))
    return records


def arm64_stat(raw: bytes) -> dict:
    """Android ARM64 stat 原始成员；供目录元组和 APK 元数据共用。"""
    if len(raw) != 128:
        raise ValueError('ARM64 stat requires 128 bytes')
    values = {name: struct.unpack_from('<' + fmt, raw, offset)[0]
              for name, fmt, offset in (
                  ('dev', 'Q', 0), ('inode', 'Q', 8), ('mode', 'I', 16),
                  ('uid', 'I', 24), ('gid', 'I', 28), ('size', 'q', 48),
                  ('blksize', 'i', 56), ('atime_sec', 'q', 72), ('atime_nsec', 'q', 80),
                  ('mtime_sec', 'q', 88), ('mtime_nsec', 'q', 96),
                  ('ctime_sec', 'q', 104), ('ctime_nsec', 'q', 112))}
    if any(not 0 <= values[name] < 1_000_000_000 for name in ('atime_nsec', 'mtime_nsec', 'ctime_nsec')):
        raise ValueError('invalid stat nanoseconds')
    return values


def field164(records: Iterable[tuple[int, str]]) -> str | None:
    """按 maps 原顺序传 (uint64 start, path)；无匹配为缺项。"""
    rows = list(records)
    selected = [next((a for a, p in rows if needle in p), None) for needle in MAP_FILTERS]
    text = ''.join(str(a & U64) + '|' for a in selected if a is not None)
    return hashlib.sha1(text.encode('ascii')).hexdigest() if text else None

def field67(entries: Iterable[tuple[str, int, int]]) -> str:
    """readdir 原顺序 (name, uint64 inode, d_type)，只取 DT_UNKNOWN/DT_REG。"""
    raw = ''.join(name + str(inode & U64) + '\n' for name, inode, kind in entries
                  if kind in (0, 8)).encode()
    return md5_hex(raw)

def field228_229(file_bytes: bytes) -> str | None:
    """缓存 miss 分支；CRC32 只处理完整8192字节块，随后摘要十进制文本。"""
    n = len(file_bytes) // 8192 * 8192
    if not n:
        raise ValueError('no full block: native submission rule outside this helper scope')
    crc = zlib.crc32(file_bytes[:n]) & 0xffffffff
    return md5_hex(str(crc).encode('ascii'))

def stat_tuple(raw: bytes) -> str:
    """320：Android ARM64 struct stat 的已验证8成员，顺序 atime/ctime/mtime。"""
    if len(raw) < 112:
        raise ValueError('ARM64 stat buffer too short')
    vals = [struct.unpack_from('<Q', raw, 8)[0]]
    vals += [struct.unpack_from('<I', raw, off)[0] for off in (16, 24, 28)]
    vals += [struct.unpack_from('<q', raw, off)[0] for off in (48, 72, 104, 88)]
    return ','.join(map(str, vals))

def field321(raw_stat: bytes, earlier_field6: str) -> str:
    """字段6来自较早的采集；不能以当前 stat 擅自重算替换它。"""
    if len(earlier_field6) != 32:
        raise ValueError('field6 must be its already collected 32-character digest')
    return md5_hex((stat_tuple(raw_stat) + earlier_field6).encode('ascii'))

def stat_hash_text(path: str, raw: bytes, timezone: str,
                   uid_name: str | None, gid_name: str | None) -> bytes:
    """5/6/7 精确 MD5 前文本。名称是 getpwuid/getgrgid 的本次结果；NULL 传 None。

    regular/directory 已以原SO验证。其他文件类型显式拒绝，不猜模板。
    """
    ino = struct.unpack_from('<Q', raw, 8)[0]
    mode, nlink, uid, gid = struct.unpack_from('<IIII', raw, 16)
    dev = struct.unpack_from('<Q', raw, 0)[0]
    rdev = struct.unpack_from('<Q', raw, 32)[0]
    size, blocks = (struct.unpack_from('<q', raw, o)[0] for o in (48, 64))
    ft = stat.S_IFMT(mode)
    if ft not in (stat.S_IFREG, stat.S_IFDIR):
        raise ValueError('unverified stat file type')
    typ = 'directory' if ft == stat.S_IFDIR else ('regular empty file' if size == 0 else 'regular file')
    perms = ('d' if ft == stat.S_IFDIR else '-') + ''.join(
        c if mode & (1 << bit) else '-' for bit, c in zip(range(8, -1, -1), 'rwxrwxrwx'))
    major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & 0xfffff000)
    minor = (rdev & 0xff) | ((rdev >> 12) & 0xffffff00)
    def stamp(off: int) -> str:
        sec, ns = struct.unpack_from('<qq', raw, off)
        dt = datetime.fromtimestamp(sec, ZoneInfo(timezone))
        return dt.strftime('%Y-%m-%d %H:%M:%S') + f'.{ns:09d} ' + dt.strftime('%z')
    text = (f'File: {path}Size: {size}\t Blocks: {blocks}\t IO Blocks: 512\t {typ}'
            f'Device: {dev:x}h/{dev}d\t Inode: {ino}\t Links: {nlink}\t Device type: {major:x},{minor:x}'
            f'Access: (0{mode & 0o7777:o}/{perms})\tUid: ({uid:5d}/{uid_name if uid_name is not None else "unknown":>8})'
            f'\tGid: ({gid:5d}/{gid_name if gid_name is not None else "unknown":>8})'
            'Access: ' + stamp(72) + 'Modify: ' + stamp(88) + 'Change: ' + stamp(104))
    return text.encode()

def field175(libraries: Mapping[str, bytes], stats: Mapping[str, tuple[int, int, int]]) -> int:
    """stats 成功项 path -> (uint64 inode, atime_sec, atime_nsec)，失败项不传。"""
    raw = b''.join(libraries.get(p, b'')[:524288] for p in
                   ('/system/lib64/libandroid.so', '/system/lib64/libandroid_runtime.so'))
    if not raw: return 0xdeadc0de
    used = False
    for i, path in enumerate(STAT_PATHS):
        if path not in stats: continue
        used = True
        ino, sec, ns = stats[path]
        raw += path.encode() + struct.pack('<Q', ino & U64)
        if i < 3: raw += struct.pack('<qq', sec, ns)
    if not used: return 0xdeadbeef
    return xxh64(raw)


def java_float_text(value: float) -> str:
    """SensorEvent原文：Java Float.toString的float32最短往返文本。

    与 %.8g 的差别在两点：|v|<1e-3、>=1e7 时用 E 记法（1.5271631E-4），
    且小数位数是最短往返位数而不是固定 8 位有效数字。
    """
    f = struct.unpack('<f', struct.pack('<f', value))[0]
    text = None
    for digits in range(1, 10):
        candidate = f'{f:.{digits}g}'
        if struct.unpack('<f', struct.pack('<f', float(candidate)))[0] == f:
            text = candidate
            break
    number = Decimal(text if text is not None else f'{f:.9g}')
    if f != 0.0 and (abs(f) < 1e-3 or abs(f) >= 1e7):
        mantissa, exponent = format(number, 'E').split('E')
        return (mantissa if '.' in mantissa else mantissa + '.0') + 'E' + str(int(exponent))
    plain = format(number, 'f')
    return plain if '.' in plain else plain + '.0'

def field236(value175: int, stats175: Mapping[str, tuple[int, int, int]],
             stats236: Mapping[str, tuple[int, int, int]]) -> dict[str, str]:
    """两次采集分别传入，不能假定相同时刻；第二段平手保留候选顺序。"""
    eligible = [(path, stats236[path][1]) for path in TIME_PATHS
                if path in stats236 and stats236[path][1] >= 1325347201]
    path_sec = min(eligible, key=lambda r: r[1]) if eligible else None
    suffix = xxh64(path_sec[0].encode() + struct.pack('<I', path_sec[1] & 0xffffffff)) if path_sec else 1
    return {'new_id': f'{value175 & U64:x}-{suffix:x}',
            'at': str(int(any(stats175[p][1] >= 1325347201 for p in STAT_PATHS[:3] if p in stats175))),
            'vi': str(int(any(stats175[p][0] >= 50001 for p in STAT_PATHS if p in stats175)))}

def field157(environment: Mapping[str, str], check_env_values: Sequence[str]) -> dict[str, str]:
    return {name: environment[name] for name in ['ANDROID_BOOTLOGO', *check_env_values]
            if name and name in environment}

def field173(states: Mapping[int, int]) -> int:
    """metric 为1..1024的2幂；状态0..7，每项占3bit。"""
    result = 0
    for metric, state in states.items():
        if metric <= 0 or metric > 1024 or metric & (metric - 1) or not 0 <= state <= 7:
            raise ValueError('invalid metric/state')
        result |= state << (3 * (metric.bit_length() - 1))
    return result

def field251_setter_values(flag: int, version: int, backup_id: int) -> str:
    """setter 的参数宽度；读已收集uint8时不能擅自再 &1。"""
    return f'{flag & 1},{version & 0xffffffff},{backup_id & 0xffffffff}'

def field251_config(dynamic_ecc: Mapping[str, object]) -> tuple[str, str]:
    """已解析的 dynamic_ecc 对象→(251文本, 另存的公钥文本)。与 setter 直接截位不同。

    原JSON配置只接受真bool、uint32整型、string；负数/浮点/字符串数字不转换。
    配置对象缺失时没有本次 setter 调用，需保留实际先前状态（初始化为0,0,0）。
    """
    def uint(v): return v if type(v) is int and 0 <= v <= 0xffffffff else 0
    pk = dynamic_ecc.get('pk')
    pk = pk if isinstance(pk, Mapping) else {}
    key = pk.get('ecc')
    key = key if isinstance(key, str) else ''
    return (field251_setter_values(int(dynamic_ecc.get('enable_dy_ecc') is True),
                                  uint(dynamic_ecc.get('enable_dy_ver')), uint(pk.get('crc_index'))), key)

def field290(records: Iterable[tuple[str, str]]) -> list[str] | None:
    """(权限四字符, path)：任一段PROT_READ|WRITE|EXEC=7，按UTF-8路径排序去重。

    p/s都可；同路径不同段的权限不合并。传解析后的原路径，未命名映射的
    'anonymous' 是原parser产生的名称。没有命中时不提交字段，不返回占位[]。
    """
    paths = {path for perm, path in records if len(perm) == 4 and perm[:3] == 'rwx'}
    return sorted(paths, key=lambda s: s.encode()) if paths else None

def injected_libraries(records: Iterable[tuple[str, str]], java_names: Iterable[str], *,
                       application_group: str, own_package: str,
                       package_exclusions: Iterable[str], filename_exclusions: Iterable[str]) -> dict[str, list[str]]:
    """41.injectso；只接收实际有序maps及callback23库名。

    application_group 是本次原生上下文从自身库路径选出的组名，须调用者采集；
    本函数不默认写 app 或某个安装目录名。两个排除表须取当前SO版本的实值。
    """
    packages = tuple(package_exclusions); whitelist = set(filename_exclusions)
    groups: dict[str, list[str]] = {}; unknown: set[str] = set()
    def append(group, name):
        values = groups.setdefault(group, [])
        if name not in values and len(values) < 10: values.append(name)
    for perm, path in records:
        if len(perm) != 4 or perm[3] != 'p': continue
        parts = path.split('/'); name = parts[-1]
        if '/data/app' in path:
            if path.endswith(('.so', '.odex', '.vdex')) and name not in whitelist:
                if len(parts) < 4: raise ValueError('unverified short application path')
                append(parts[-4], name)
        elif ('x' == perm[2] and path.startswith('/data') and own_package not in path
              and not any(pkg in path for pkg in packages) and not name.endswith('.odex')):
            if not name: raise ValueError('unverified empty filename')
            if len(unknown) < 5: unknown.add(name)
    for name in java_names:
        if name not in whitelist: append(application_group, name)
    if unknown: groups['unknown'] = sorted(unknown, key=lambda s: s.encode())
    return groups

def field91(monotonic_ns: int) -> str:
    """本次 CLOCK_MONOTONIC 纳秒→MT19937→16字节→UUIDv4；非设备稳定ID。"""
    return uuid_from_seed((monotonic_ns ^ 0xabcdef12) & 0xffffffff)

def field194(environment_names: Iterable[str]) -> int:
    names = set(environment_names)
    return sum(1 << i for i, name in enumerate(('VMOS_SYS_NUM', 'TANGBOX', 'VMOS_ROOT_DIR')) if name in names)

def field98(gps_enabled: bool, wifi_connecting_or_connected: bool,
            mobile_connecting_or_connected: bool) -> int:
    return (2 if gps_enabled else 0) | (4 if wifi_connecting_or_connected else 0) | (8 if mobile_connecting_or_connected else 0)

def field319(own_stat_ok: bool, gms_stat_ok: bool, store_stat_ok: bool) -> int:
    return (4 if own_stat_ok else 0) | (2 if gms_stat_ok else 0) | (1 if store_stat_ok else 0)

def field225(stat_ok: bool, atime_sec: int, atime_nsec: int, ctime_nsec: int) -> bool:
    return stat_ok and (atime_sec > 2 or atime_nsec != ctime_nsec)

def field152_entry_pattern(entry_first4: bytes) -> bool:
    """只实现最终指令谓词；页面可读/驻留及符号表必须另行采集验证。"""
    if len(entry_first4) != 4: raise ValueError('need exactly four instruction bytes')
    word = int.from_bytes(entry_first4, 'little')
    return word >> 24 == 0xd4 and word & 0x1c == 0

def package_tuple(der: bytes, size: int, version_name: str, version_code: int,
                  first_install_ms: int, last_update_ms: int, inode: int | None) -> str:
    """338/339/340：签名摘要和size之间没有逗号。stat失败传size=0、inode=None。"""
    return (md5_hex(der) + str(size) + ',' + version_name + ',' + str(version_code) + ',' +
            str(first_install_ms) + ',' + str(last_update_ms - first_install_ms) + ',' +
            (str(inode & U64) if inode is not None else ''))


def stat_buffer(values: Mapping[str, int]) -> bytes:
    """将明确提供的stat成员转成Android ARM64布局；不读取电脑上的stat。"""
    raw = bytearray(128)
    for name, offset, fmt in (
        ('dev', 0, 'Q'), ('ino', 8, 'Q'), ('mode', 16, 'I'), ('nlink', 20, 'I'),
        ('uid', 24, 'I'), ('gid', 28, 'I'), ('rdev', 32, 'Q'), ('size', 48, 'q'),
        ('blocks', 64, 'q'), ('atime_sec', 72, 'q'), ('atime_nsec', 80, 'q'),
        ('mtime_sec', 88, 'q'), ('mtime_nsec', 96, 'q'),
        ('ctime_sec', 104, 'q'), ('ctime_nsec', 112, 'q'),
    ):
        struct.pack_into('<' + fmt, raw, offset, values[name])
    return bytes(raw)


def stat_md5(path: str, values: Mapping, timezone: str) -> str:
    """5/6/7：stat成员→原生精确格式化文本→MD5。纳秒、时区、属主名均参与。"""
    text = stat_hash_text(path, stat_buffer(values), timezone,
                          values['uid_name'], values['gid_name'])
    return md5_hex(text)


def jni_distance(find_class: int, define_class: int, salt: int = 5940) -> str:
    """303：地址绝对差，仅最低字节异或。输入是当前进程函数指针。"""
    return str(abs(find_class - define_class) ^ salt_mask(salt))


def jni_pointer(pointer: int, salt: int = 5940) -> str:
    """304/305：地址小写hex文本→逐字节异或→大写hex。"""
    return bytes(byte ^ salt_mask(salt) for byte in f'{pointer:x}'.encode('ascii')).hex().upper()


def cpu_count(possible: str) -> int:
    """21：CPU possible范围的最大编号+1，不是枚举条数。"""
    return max(int(part.split('-')[-1]) for part in possible.strip().split(',')) + 1


def font_md5(selected_entries: Sequence[tuple[str, int]]) -> str:
    """67：已通过DT_REG/DT_UNKNOWN筛选的名字/inode序列，保留原readdir顺序。"""
    return md5_hex(''.join(name + str(ino & U64) + '\n' for name, ino in selected_entries).encode())


def apk_stat_times(raw: bytes) -> tuple[str, str, str, str]:
    """315/316/317/318：ARM64 stat的atime/ctime/mtime毫秒与文件长度。"""
    values = []
    for offset in (72, 104, 88):
        seconds, nanos = struct.unpack_from('<qq', raw, offset)
        if not 0 <= nanos < 1_000_000_000:
            raise ValueError('invalid stat nanoseconds')
        values.append(str(seconds * 1000 + nanos // 1_000_000))
    values.append(str(struct.unpack_from('<q', raw, 48)[0]))
    return tuple(values)


def camera_equal_bits(records: Sequence[str]) -> int:
    """190：恰好两条5列记录，忽略cameraId，比较其余非空列。"""
    if len(records) != 2:
        return 0
    left, right = (record.split(',') for record in records)
    if len(left) != 5 or len(right) != 5:
        return 0
    return sum(1 << i for i, (a, b) in enumerate(zip(left[1:], right[1:])) if a and a == b)
