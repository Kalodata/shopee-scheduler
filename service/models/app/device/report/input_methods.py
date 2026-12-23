"""输入法、输入设备名称和相关计数/设置。 字段定义与来源注释随模块保存。"""

from pydantic import BaseModel, Field, model_serializer


class InputMethodManager(BaseModel):
    """18：保留包名列表，JSON导出为数组；去空、保序去重，最多10项。"""
    packages: list[str] = Field(description='InputMethodManager.getInputMethodList()返回的包名')

    @model_serializer(when_used='json')
    def serialize(self) -> list[str]:
        return list(dict.fromkeys(name for name in self.packages if name))[:10]


class InputFields(BaseModel):
    """输入法、输入设备名称和相关计数/设置。"""
    field_18: InputMethodManager = Field(description='输入法包名列表')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：原DEX
    # InputManager.getInputDeviceIds→getInputDevice；默认getName，toString中第一个:在Descriptor:之前时改取二者之间子串trim；reflect
    # isExternal=false标内部；DTO按name的Java String.compareTo排序（空值优先），输出所有非空名字、保留重复，以逗号连接→4233；另一去重辅助函数未被此路径调用。
    field_137: str = Field(description='输入设备名称整理后逗号串')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：以上137整理、排序且保留重复的完整逗号串→UTF-8 MD5→lowercase hex→4234；更正旧说明的去重：当前实际vwuuvwwvw路径不去重；独立去重辅助函数没有被此调用。
    field_138: str = Field(description='输入设备名称串UTF-8的MD5')

    # 来源：本版本SO/DEX的对应collector、getter或缓存；具体调用及成员见生成规则。
    # 规则：InputMethodManager.getInputMethodList的包名：去空、保序去重，累计到10个即停止在uvvuvvwwu(4114,fallback)配置中取indexOf首索引；未命中不置位；原DEX明确const-wide/16
    # 1→shl-long→or-long，不是int移位；有效位号index&63，bit63置位后按有符号64位十进制输出；index32=4294967296，index63=-9223372036854775808，index64回绕到bit0=1；随后command4289→report193；阶段21及更早说明中的Java
    # int/超32位未验证已纠正；原Java API线程未在宿主执行，边界以原DEX指令、Java17实际long运算及原SO接收高位/负值的三层证据区分。
    field_193: str = Field(description='输入法命中配置表的位掩码')

    # 来源：Settings.Secure.getString(ContentResolver,"default_input_method")
    # 规则：Settings.Secure.getString(ContentResolver,"default_input_method")原文；独立diag.input19/.Ime进入196。
    field_196: str = Field(description='默认输入法组件设置')
