"""Select measured protocol layouts by config_type, independently of motion args."""
import hashlib

from pydantic import BaseModel


class ProtocolRevision(BaseModel):
    name: str
    mode: str
    config_sha256: str
    pc_spec: str | None = None
    pc_type11_spec: str | None = None


REVISIONS = (
    ProtocolRevision(name='pc_69831830', mode='web', config_sha256='291ba717d621f490530dcf5a2d3e27ea68e3078f78414b08853a6f630e9aa28d', pc_spec='a0_pc_69831830.json', pc_type11_spec='a0_pc_69831830_type11.json'),
    ProtocolRevision(name='pc_aabe2701', mode='web', config_sha256='87c0f30376003cad88887fd0e550f252e17fc118e841f58ba8c52fe831c10595', pc_spec='a0_pc_aabe2701.json'),
    ProtocolRevision(name='pc_5a2382fb', mode='web', config_sha256='3c0e1aecad3ea40557c65a289df8168c65708a1253723eefb6baf3231930736c'),
    ProtocolRevision(name='h5_870e141', mode='h5', config_sha256='b8c0af7929d1209325c2ac8160eaff18e1d0acf33a465a5ffbdf4184fc77114d'),
    ProtocolRevision(name='h5_10420', mode='h5', config_sha256='6606acaa62ebac7384986e5f37abbcb70aee40847835de576a617ee3b3718c63'),
)


def revision_by_name(name: str) -> ProtocolRevision:
    for revision in REVISIONS:
        if revision.name == name:
            return revision
    raise ValueError('未核对的协议修订：' + name)


def select_revision(config_type: bytes, mode: str) -> ProtocolRevision:
    digest = hashlib.sha256(config_type).hexdigest()
    for revision in REVISIONS:
        if revision.mode == mode and revision.config_sha256 == digest:
            return revision
    raise ValueError(f'未核对的 config_type：mode={mode}, sha256={digest}；不能仅按 SDK 数字或 args 选择封包格式')
