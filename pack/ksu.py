"""Package the Android NDK build and public examples only."""

import re
import sys
import zipfile
from pathlib import Path


def package(binary, version):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)-r(\d+)", version)
    if not match:
        raise ValueError("轻渡版本号格式错误")
    major, minor, patch, revision = map(int, match.groups())
    code = ((major * 100 + minor) * 100 + patch) * 1000 + revision
    props = f"""id=qingdu_mobile
name=轻渡 · 手机转发
version={version}
versionCode={code}
author=Qingdu
description=本地 TCP 转发。支持 IPv6 优先回退 IPv4，也可手选 IPv4 或 IPv6。点「操作」应用配置、查看连接与 DNS 状态。
"""
    root = Path(__file__).resolve().parents[1]
    source = root / "cmd" / "qingdu-mobile"
    out = root / "dist" / f"qingdu-mobile-{version}-ksu-arm64.zip"
    out.parent.mkdir(exist_ok=True)
    data = binary.read_bytes()
    if data[:4] != b"\x7fELF" or data[18:20] != b"\xb7\x00" or b"android_setsocknetwork" not in data:
        raise ValueError("请传入支持 Android 系统 DNS 和物理网络绑定的 ARM64 NDK 版程序")
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as module:
        module.writestr("module.prop", props)
        module.writestr("skip_mount", b"")
        module.writestr("qingdu-mobile", data)
        for name in ("termux.sh", "mobile.conf.example", "ksu/service.sh", "ksu/customize.sh",
                     "ksu/action.sh", "ksu/uninstall.sh"):
            script = source / name
            module.writestr(script.name, script.read_text(encoding="utf-8"))
    print(out)


if __name__ == "__main__":
    package(Path(sys.argv[1]), sys.argv[2])
