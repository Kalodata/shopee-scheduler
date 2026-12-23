"""公共对象、分隔文本记录、设备号及协议值转换。 字段定义与来源注释随模块保存。"""

from typing import ClassVar
from pydantic import BaseModel, ConfigDict, Field, model_serializer, model_validator


class ReportObject(BaseModel):
    """数字键、包名键等用alias保留协议名字，同时允许按Python成员名填写。"""
    model_config = ConfigDict(populate_by_name=True)


class TupleRecord(ReportObject):
    """字段固定、按声明顺序拼接的文本记录；Python中保留各成员。"""
    separator: ClassVar[str] = ','  # 文本记录字段拼接分隔符

    @model_validator(mode='before')
    @classmethod
    def parse_text(cls, value):
        if isinstance(value, str):
            parts = value.split(cls.separator)
            if len(parts) != len(cls.model_fields):
                raise ValueError(f'{cls.__name__}需要{len(cls.model_fields)}列')
            return dict(zip(cls.model_fields, parts))
        return value

    def to_text(self) -> str:
        values = []
        for name in type(self).model_fields:
            value = getattr(self, name)
            values.append(value.to_text() if isinstance(value, TupleRecord)
                          else str(int(value)) if isinstance(value, bool) else str(value))
        return self.separator.join(values)

    @model_serializer(when_used='json')
    def serialize(self) -> str:
        return self.to_text()


class DeviceNumber(TupleRecord):
    """major:minor；默认0:19仅为两机proc项的共同值。"""
    separator: ClassVar[str] = ':'  # 主次设备号分隔符
    major: int = Field( description='Linux设备主号')
    minor: int = Field( description='Linux设备次号')


def structured_value(value):
    """只做协议序列化：对象保留alias，文本元组转回字符串，列表保留顺序。"""
    if isinstance(value, BaseModel):
        return value.model_dump(mode='json', by_alias=True)
    if isinstance(value, list):
        return [structured_value(item) for item in value]
    return value
