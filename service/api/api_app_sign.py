"""App（业务）签名接口。"""
import traceback

from fastapi import APIRouter

from algorithm.app.signature.hashes import xxhash32
from algorithm.app.utilsAlgorithm.bitmap import explain_bitmap
from algorithm.app.device.encrypt import encrypt_body
from algorithm.app.device.materials import make_body_params
from algorithm.app.signature.core import encrypt_slots as encrypt_slot_values
from algorithm.app.signature.core import sign_report
from algorithm.app.signature.core import sign as sign_request, decrypt as decrypt_request

from service.models.app.device.ConfigEncryptRequestModel import ConfigEncryptRequest
from service.models.app.signature.SignRequestModel import SignRequest
from service.models.app.signature.DecryptRequestModel import DecryptRequest
from service.models.app.utilsAlgorithm.BitmapDecryptRequestModel import BitmapDecryptRequest
from service.models.app.utilsAlgorithm.RiHashRequestModel import RiHashRequest
from service.models.app.device.ReportSignRequestModel import ReportSignRequest

router = APIRouter()


@router.post("/v1/sign/encrypt", name="Shopee Sign",
             description="device_model及可选runtime → 请求头；显式参数优先，缺省本地补齐，不推进计数或会话")
def sign(request: SignRequest):
    try:
        return {"data": sign_request(request)}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v1/sign/decrypt", name="Shopee Decrypt",
             description="长值解密；model_only=true只返回可直接回填的完整device_model")
def decrypt_long(request: DecryptRequest):
    try:
        return {"data": decrypt_request(request)}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v1/bitmap/decrypt", name="Shopee Bitmap Decrypt",
             description="解析槽5 sdk_bitmap，返回置位编号、字节位置和已确认含义；未知位保持未知")
def decrypt_bitmap(request: BitmapDecryptRequest):
    try:
        return {"data": explain_bitmap(request.bitmap)}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v1/ri_hash/encrypt", name="Shopee RI Hash",
             description="明文槽9的uint32 ri_hash")
def hash_ri(request: RiHashRequest):
    try:
        return {"data": {"ri_hash": xxhash32(request.x_sap_ri.encode("ascii"), seed=0)}}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v1/report/sign", name="Shopee Device Shpssdk Report Sign", description="设备上报两头签名")
def report(request: ReportSignRequest):
    try:
        return {"data": sign_report(
            request.body,
            request.state,
            details=request.details,
            runtime=request.runtime,
        )}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v1/config/encrypt", name="Shopee Config Encrypt",
             description="config/report 明文字段 → 加密 Base64 正文；缺省加密材料本地生成并回传")
def encrypt_config(request: ConfigEncryptRequest):
    try:
        generated = make_body_params(
            timestamp_ms=request.timestamp_ms,
            sdk_version=request.sdk_version,
            extra_tlv_hex=request.extra_tlv_hex,
        )
        params = {
            "report_nonce": request.report_nonce or generated["report_nonce"],
            "timestamp_ms": (request.timestamp_ms if request.timestamp_ms is not None
                             else generated["timestamp_ms"]),
            "iv_hex": request.iv_hex or generated["iv_hex"],
            "mask_hex": request.mask_hex or generated["mask_hex"],
            "prefix_hex": request.prefix_hex or generated["prefix_hex"],
        }
        body = encrypt_body(request.fields, **params)
        return {"data": {"body": body, **params}}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}


@router.post("/v1/slot/encrypt", name="Shopee Slot Encrypt",
             description="device_model → 加密后的槽位长值；返回键名为本次动态头名")
def encrypt_slot(request: SignRequest):
    try:
        return {"data": encrypt_slot_values(request)}
    except Exception as e:
        traceback.print_exc()
        return {"status": 400, "message": str(e)}
