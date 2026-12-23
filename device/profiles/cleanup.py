"""清理机型模型携带的其他市场历史内容；不改地区事实或伪造外部结果。"""
import re

from service.models.app.device.report.report_model import DeviceReport


def attestation_packages(text: str | None) -> set[str]:
    packages = set()
    for match in re.finditer(r'ATTESTATION_APPLICATION_ID, value: Blob\(\[([^]]*)\]\)', text or ''):
        raw = bytes(int(value.strip()) & 255 for value in match[1].split(',') if value.strip())
        packages.update(value.decode() for value in re.findall(rb'com\.shopee\.[a-z]+', raw))
    return packages


def clean_model_profile(profile: DeviceReport) -> None:
    package = profile.field_76
    removed = [entry for entry in profile.field_38.packages
               if entry.package_name.startswith('com.shopee.') and entry.package_name != package]
    for entry in removed:
        if entry.is_system:
            profile.field_147.system -= 1
        elif entry.first_install_ms % 1000 == 0:
            profile.field_147.rounded_time_non_system -= 1
        else:
            profile.field_147.ordinary_non_system -= 1
    profile.field_38.packages = [entry for entry in profile.field_38.packages if entry not in removed]
    mini = profile.field_268.payload
    mini.pkgname = package
    mini.appVer = profile.field_14
    if attestation_packages(profile.field_247) - {package}:
        profile.field_247 = None
