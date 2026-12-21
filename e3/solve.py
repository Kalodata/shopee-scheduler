# -*- coding: utf-8 -*-
"""一键跑 E3 链路（迁移自 verify_bundle/run_e3_structured.py）。

未命中 Redis 距离库时本轮直接退出，这里换新会话重试；命中并提交后打印结果。
用法：直接右键运行（PyCharm）/ `python solve.py`。
"""
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "run_e3.py"
MAX_ATTEMPTS = 8


def main() -> int:
    for i in range(1, MAX_ATTEMPTS + 1):
        p = subprocess.run([sys.executable, "-u", str(SCRIPT)], cwd=str(HERE),
                           capture_output=True, text=True, timeout=900)
        out = p.stdout + p.stderr
        lines = [ln for ln in out.splitlines()
                 if ("generate error=" in ln or "verify:" in ln
                     or "解密:" in ln or "✅" in ln or "❌" in ln)]
        print(f"[{i}/{MAX_ATTEMPTS}] rc={p.returncode} " + " | ".join(lines[-3:])[:300], flush=True)
        if "✅ PASS" in out:
            print("\n".join(out.splitlines()[-12:]))
            return 0
    print(f"{MAX_ATTEMPTS} 轮内未通过（多为距离库未命中，可再跑一次）")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
