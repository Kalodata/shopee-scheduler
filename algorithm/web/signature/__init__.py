# -*- coding: utf-8 -*-
"""Web SAP 签名：纯算入口 + V8 运行时入口。"""
from algorithm.web.signature.core import sign, sign_sap
from algorithm.web.signature.pure_signer import PureSigner

__all__ = ["sign", "sign_sap", "PureSigner"]
