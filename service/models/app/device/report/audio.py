"""铃声设置、音频流API和Settings成员。 字段定义与来源注释随模块保存。"""

from pydantic import BaseModel, Field, field_validator, model_serializer

from service.models.app.device.report.report_common import ReportObject


class RingtoneSettings(ReportObject):
    alarm: str = Field( alias='0', description='alarm_alert归一化结果')
    notification: str = Field( alias='1', description='notification_sound归一化结果')
    ringtone: str = Field( alias='2', description='ringtone归一化结果')
    ringtone2: str = Field( alias='3', description='ringtone2，空时回退ringtone_2')


AUDIO_SETTING_NAMES = [
    ['volume_voice', 'volume_voice_speaker', 'volume_voice_usb_headset', 'volume_voice_earpiece', 'volume_voice_bt_a2dp', 'volume_voice_headphone'],
    ['volume_system'],
    ['volume_ring', 'volume_ring_speaker', 'volume_ring_earpiece', 'volume_ring_headphone', 'volume_ring_bt_a2dp', 'volume_ring_bt_sco', 'volume_ring_bt_sco_hs'],
    ['volume_music', 'volume_music_speaker', 'volume_music_usb_headset', 'volume_music_earpiece', 'volume_music_headphone', 'volume_music_bt_a2dp', 'volume_music_remote_submix'],
    ['volume_alarm', 'volume_alarm_speaker'],
    ['volume_notification', 'volume_notification_speaker', 'volume_notification_earpiece', 'volume_notification_headphone', 'volume_notification_bt_a2dp'],
    ['volume_bluetooth_sco', 'volume_bluetooth_sco_speaker', 'volume_bluetooth_sco_earpiece', 'volume_bluetooth_sco_bt_a2dp', 'volume_bluetooth_sco_bt_sco', 'volume_bluetooth_sco_bt_sco_hs'],
]


class AudioVolumeLevels(ReportObject):
    minimum: int = Field(description='音频流最小音量（AudioManager.getStreamMinVolume）')
    maximum: int = Field(description='音频流最大音量（AudioManager.getStreamMaxVolume）')
    current: int = Field(description='音频流当前音量（AudioManager.getStreamVolume）')


class AudioStreamVolume(ReportObject):
    stream_type: int = Field(ge=0, le=6, description='Android音频流编号')
    levels: AudioVolumeLevels | None = Field(default=None, description='API三列；当前流6异常时没有这三列')
    settings: dict[str, int] = Field(description='按原Settings.System键名填写；-1为读取缺失哨兵')

    @classmethod
    def from_text(cls, value: str, stream_type: int):
        parts = list(map(int, value.split(',')))
        names = AUDIO_SETTING_NAMES[stream_type]
        if len(parts) == len(names) + 3:
            levels = AudioVolumeLevels(minimum=parts[0], maximum=parts[1], current=parts[2])
            parts = parts[3:]
        elif len(parts) == len(names):
            levels = None
        else:
            raise ValueError('音频流列数与已验证的API/Settings顺序不一致')
        return cls(stream_type=stream_type, levels=levels, settings=dict(zip(names, parts)))

    @model_serializer(when_used='json')
    def serialize(self) -> str:
        values = [] if self.levels is None else [self.levels.minimum, self.levels.maximum, self.levels.current]
        values += [self.settings[name] for name in AUDIO_SETTING_NAMES[self.stream_type]]
        return ','.join(map(str, values))


class AudioStreams(ReportObject):
    voice: AudioStreamVolume = Field(
        alias='0',
        description='通话音频流音量配置（STREAM_VOICE_CALL）',
        
    )
    system: AudioStreamVolume = Field(
        alias='1',
        description='系统音频流音量配置（STREAM_SYSTEM）',
        
    )
    ring: AudioStreamVolume = Field(
        alias='2',
        description='铃声音频流音量配置（STREAM_RING）',
        
    )
    music: AudioStreamVolume = Field(alias='3', description='媒体音乐音频流音量配置（STREAM_MUSIC）')
    alarm: AudioStreamVolume = Field(
        alias='4',
        description='闹钟音频流音量配置（STREAM_ALARM）',
        
    )
    notification: AudioStreamVolume = Field(
        alias='5',
        description='通知音频流音量配置（STREAM_NOTIFICATION）',
        
    )
    bluetooth_sco: AudioStreamVolume = Field(
        alias='6',
        description='蓝牙SCO音频流音量配置（STREAM_BLUETOOTH_SCO）',
        
    )

    @field_validator('*', mode='before')
    @classmethod
    def parse_stream(cls, value, info):
        if isinstance(value, str):
            stream_type = int(cls.model_fields[info.field_name].alias)
            return AudioStreamVolume.from_text(value, stream_type)
        return value


class AudioFields(BaseModel):
    """铃声设置、音频流API和Settings成员。"""
    # 来源：/system/media/audio/
    # 规则：Settings.System依次alarm_alert、notification_sound、ringtone、ringtone2（空时回退ringtone_2）→JSON键0..3；content://media/internal/audio/media/前缀替换为-，file:///system/media/audio/替换为+，保留后缀query；其他URI原样，空值为空串。
    field_261: RingtoneSettings = Field(
        description='铃声/通知音URI归一化对象',
        
    )

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：JSON键0..6为Android音频stream；0..5先getStreamMinVolume/getStreamMaxVolume/getStreamVolume三个int，再按已验证Settings.System顺序追加；6因getStreamMinVolume抛IllegalArgumentException，未写入这三个前缀，只有六个Settings值；Settings缺失记-1；完整每列来源见stage14-audio-settings-order.json。
    field_262: AudioStreams = Field(
        description='音频流API及Settings列对象',
    )
