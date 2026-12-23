"""可变化任务插件包：每个任务就是一个独立的 .py 文件，支持动态传入用户配置（api_base/api_key/source/platform）。"""
from __future__ import annotations

import importlib
from typing import Any

from tasks.base import BaseTaskPlugin


def load_task_plugin(task_name: str, client_cfg: dict[str, Any] | None = None) -> BaseTaskPlugin:
    mod_name = task_name if "." in task_name else f"tasks.{task_name}"
    mod = importlib.import_module(mod_name)
    plugin_cls = getattr(mod, "TaskPlugin", None)
    if plugin_cls is None:
        raise RuntimeError(f"任务模块 {mod_name} 缺少 TaskPlugin 类")
    try:
        plugin = plugin_cls(client_cfg=client_cfg)
    except TypeError:
        plugin = plugin_cls()
    if not isinstance(plugin, BaseTaskPlugin):
        raise TypeError(f"{mod_name}.TaskPlugin 必须继承 BaseTaskPlugin")
    return plugin
