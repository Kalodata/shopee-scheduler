"""验证码主线：get_config → generate → recognize → verify → certificate。

每一步见captcha.steps下对应文件；三代二维答案与拖放时间线用明确数据模型传递。
默认只返回最终凭证 x；排查时传 detail=True 拿完整中间结果。
"""
import time
from dataclasses import replace
from urllib.parse import urlparse

from captcha import config
from captcha.platforms import select_platform
from captcha.protocol import a0_env
from captcha.protocol.a0 import captcha_geometry
from captcha.protocol.revisions import select_revision
from captcha.protocol.pc_current import get_spec
from captcha.protocol.type11 import DragDropState
from captcha.recognize import recognize, locate_piece
from captcha.steps.certificate import exchange_certificate, read_certificate_token
from captcha.steps.generate import generate, read_captcha
from captcha.steps.get_config import get_config, read_tracking_id
from captcha.steps.page import CaptchaPage, read_page
from captcha.steps.verify import build_submission, read_verify_result, send_verify
from captcha.utils.session import new_session
from captcha.utils.signers import get_signer
from captcha.utils.trajectory import gen_traj, to_a0_keyframes, dragdrop_keyframes

SUPPORTED_TYPES = (5, 10, 11)


def prepare_profile(platform, page: CaptchaPage, fingerprint=None,
                    random_fingerprint=None) -> a0_env.A0Profile:
    """本次流程唯一的设备指纹；URL 的业务字段覆盖到副本上。"""
    supplied = fingerprint is not None
    if fingerprint is None:
        if random_fingerprint is None:
            random_fingerprint = config.RANDOM_FINGERPRINT
        fingerprint = a0_env.get_profile(random_fingerprint, origin=page.origin)
    profile = replace(fingerprint, origin=page.origin,
                      app_key=page.app_key, scene=page.scene)
    if platform.user_agent and not supplied:
        profile.ua = platform.user_agent
    return profile


def build_keyframes(distance: int, profile: a0_env.A0Profile, mode: str,
                    protocol_revision: str = "pc_5a2382fb") -> list:
    points = gen_traj(distance)
    points[0]["x"] = 0.0
    points[0]["y"] = 0.0
    points[-1]["x"] = float(distance)
    geometry = captcha_geometry(profile, mode, protocol_revision=protocol_revision)
    # 五/六参数只改变答案映射；轨迹时钟都从本次识别完成后开始。
    # 为出现→按下保留配置的间隔，提交前再等待整条时间线完成。
    press_time = int(time.time() * 1000) + config.PRESS_LEAD_MS
    keyframes = to_a0_keyframes(points, geometry["handle_x"], geometry["handle_y"], base_ts=press_time)
    if keyframes[-1][0] - keyframes[0][0] != distance:
        raise ValueError("轨迹首尾位移与识别答案不一致")
    return keyframes


def wait_for_keyframes(keyframes: list, end_timestamp: int | None = None) -> None:
    """等到末点及其向上取整的 Date 采集时刻，避免把未来轨迹立即提交。"""
    # _timeline / _events 还会记录抬起后最多 63ms 的收尾事件。
    collection_end = -(-((end_timestamp if end_timestamp is not None else keyframes[-1][2])+63)//1000)*1000
    remaining = (collection_end - time.time() * 1000) / 1000
    if remaining > 0:
        time.sleep(remaining)


def build_dragdrop_state(target, profile, protocol_revision: str, appear_timestamp: int):
    geometry=get_spec(protocol_revision,11)['dragdrop_geometry']
    background_x=geometry['background_x']+(profile.inner_width-geometry['viewport_width'])/2
    background_y=geometry['background_y']+(profile.inner_height-geometry['viewport_height'])/2
    start_x=background_x+geometry['background_width']-target.width/2
    start_y=background_y-geometry['piece_above_background']+target.height/2
    end_x=background_x+target.x+target.width/2
    end_y=background_y+target.y+target.height/2
    press=int(time.time()*1000)+config.PRESS_LEAD_MS
    frames=dragdrop_keyframes(start_x,start_y,end_x,end_y,press)
    state=DragDropState(x=target.x,y=target.y,piece_width=target.width,piece_height=target.height,
        background_x=background_x,background_y=background_y,appear_timestamp=appear_timestamp,
        verify_timestamp=frames[-1][2]+390)
    return frames,state


def _failure(stage: str, error: str, detail: bool, **extra) -> dict:
    result = {"ok": False, "x": None, "stage": stage, "error": error}
    if detail:
        result.update(extra)
    return result


def solve(page_url: str, proxy: str = "", cookies: dict | None = None, *,
          fingerprint=None, random_fingerprint=None, sap_profile=None,
          sign_engine: str | None = None,
          exchange_certificate_after_verify: bool | None = None,
          detail: bool = False, allowed_types: tuple[int, ...] | None = None) -> dict:
    page = read_page(page_url)
    platform = select_platform(page)
    profile = prepare_profile(platform, page, fingerprint=fingerprint,
                              random_fingerprint=random_fingerprint)
    config_type = platform.config_type_path.read_bytes()
    revision = select_revision(config_type, page.mode)
    session = new_session(proxy, cookies, user_agent=profile.ua,
                          accept_language=profile.accept_language)
    signer = get_signer(page.origin, sign_engine or platform.sign_engine, sap_profile)

    try:
        base_ts = int(time.time() * 1000)

        # 1. get_config：弹窗/无 tracking_id 时先取
        tracking_id = page.tracking_id
        if not tracking_id:
            get_config_response = get_config(session, signer, page)
            tracking_id = read_tracking_id(get_config_response, page)

        # 2. generate：取验证码
        generate_response = generate(session, signer, page, platform, tracking_id,
                                     config_type=config_type)
        captcha = read_captcha(generate_response, tracking_id)
        captcha_type = captcha["captcha_type"]
        appear_timestamp=int(time.time()*1000)
        captcha_args = (captcha.get("captcha_body") or {}).get("args") or []

        if captcha_type not in SUPPORTED_TYPES:
            return _failure("type", "该题型暂不支持（仅支持 5 / 10 / 11）", detail,
                            captcha_type=captcha_type, mode=page.mode,
                            tracking_id=captcha["request_tracking_id"])
        if allowed_types is not None and captcha_type not in allowed_types:
            return _failure('type','本次只处理指定题型',detail,captcha_type=captcha_type,
                            tracking_id=captcha['request_tracking_id'])
        if captcha_type != 11 and len(captcha_args) not in (5, 6):
            return _failure("type", "滑块识别需要本次 generate 的 5/6 参数曲线", detail,
                            captcha_type=captcha_type, mode=page.mode,
                            tracking_id=captcha["request_tracking_id"])

        # 3. 识别：按本次 args 选运动算法；五参数 PC 仍使用 Web 协议。
        #    二代五参数取图库 x 反算，六参数保留旧 n；只有对应代才加载模型。
        drag_drop=None
        target=None
        distance=None
        if captcha_type == 11:
            if page.mode!='web' or revision.pc_type11_spec is None:
                return _failure('type','当前协议修订尚未核对三代拖放结构',detail,captcha_type=11)
            target=locate_piece(captcha)
            if target is not None and target.grade=='low':
                return _failure('recognize','三代模型置信度低，未提交验证；请换图',detail,
                                captcha_type=11,recognition=target.model_dump(),
                                tracking_id=captcha['request_tracking_id'])
        else:
            distance = recognize(captcha, captcha_type)
        if target is None and distance is None:
            return _failure("recognize", "未识别出可用的手柄位移", detail,
                            captcha_type=captcha_type, mode=page.mode,
                            tracking_id=captcha["request_tracking_id"])

        # 4. 生成轨迹并等待实际时间走完；不额外固定等待 base+7s。
        if target is not None:
            keyframes,drag_drop=build_dragdrop_state(target,profile,revision.name,appear_timestamp)
            wait_for_keyframes(keyframes,end_timestamp=drag_drop.verify_timestamp)
        else:
            keyframes = build_keyframes(distance, profile, page.mode, protocol_revision=revision.name)
            wait_for_keyframes(keyframes)

        # 5. verify：先组装，再发送原始请求，最后解析响应
        type11_options={'drag_drop':drag_drop} if drag_drop is not None else {}
        submission = build_submission(
            page, captcha["captcha_id"], captcha_type, keyframes, base_ts,
            profile=profile, config_type=config_type,
            base_lead_ms=config.BASE_LEAD_MS, tracking_id=captcha["request_tracking_id"], **type11_options)
        verify_response = send_verify(session, signer, page, submission.body)
        verification = read_verify_result(
            verify_response, captcha["captcha_id"], submission.decrypt_key)
        verification.update(submission.details)
        result = {"ok": verification["ok"], "x": None, "captcha_type": captcha_type,
                  "captcha_id": captcha["captcha_id"], "tracking_id": captcha["request_tracking_id"],
                  "mode": page.mode, "distance": distance, "verify": verification,
                  "captcha_signature": verification["captcha_signature"]}
        if target is not None:
            result['position']={'x':target.x,'y':target.y}
            result['recognition']=target.model_dump()
        if not result["ok"]:
            result["error"] = verification.get("error") or "验证未通过"
            result["stage"] = "verify"

        # 6. 换证：Web 非弹窗默认换证，最终凭证取响应里的 x
        if exchange_certificate_after_verify is None:
            exchange_certificate_after_verify = config.EXCHANGE_CERTIFICATE and not page.is_popup
        if result["ok"] and exchange_certificate_after_verify and page.mode == "web":
            signature = verification["decrypted"]["data"]["captcha_signature"]
            try:
                certificate_response = exchange_certificate(
                    session, signer, page, signature, captcha["request_tracking_id"])
            except Exception as error:
                certificate = {"http": None, "raw": "", "cert_len": 0, "x": None,
                               "error": type(error).__name__ + ": " + str(error)}
            else:
                certificate_token = read_certificate_token(certificate_response)
                certificate = {
                    "http": certificate_response.status_code,
                    "raw": certificate_response.text,
                    "cert_len": len(certificate_token) if certificate_token else 0,
                    "x": certificate_token,
                }
                if certificate_token:
                    host = urlparse(page.origin).hostname
                    session.cookies.set("AC_CERT_D", certificate_token, domain="." + host)
            result["certificate"] = certificate
            result["x"] = certificate.get("x")
            if not result["x"]:
                result["ok"] = False
                result["stage"] = "certificate"
                result["error"] = certificate.get("error") or "换证未返回 x"
        elif result["ok"]:
            # App/H5 或显式跳过换证：captcha_signature 即最终凭证
            result["x"] = result["captcha_signature"]

        if not detail:
            final = {"ok": result["ok"], "x": result["x"]}
            if not result["ok"]:
                final["error"] = result.get("error") or "验证失败"
                final["stage"] = result.get("stage")
            return final
        return result
    finally:
        session.close()


if __name__ == '__main__':
    captcha_body = {'error': 0,
                    'data': {'captcha_id': '648bc8a36c3-b27e-4806-9330-a34ed75d4ffa-6b080458', 'captcha_type': 10,
                             'desc': '', 'sampling_frequency': 20, 'captcha_body': {
                            'bg_img': 'data:image/jpeg;base64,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"',
                            'puzzle_img': 'data:image/jpeg;base64,iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAH0lEQVR4nGKxsjCvZmRhYWX6z8Bw68/vP+KAAAAA//8nfgYcWGQOMwAAAABJRU5ErkJggg==',
                            'y_coordinate': 0, 'type_img': 1, 'audio_data': '',
                            'args': [-0.002912260381381819, 0.7601055911221773, 57.934363591664656,
                                     0.010081726905774769, 3.830502119329841, 0], 'tips_img': '',
                            'refresh_frequency': 30}, 'tracking_id': '648bc8a36c3-b27e-4806-9330-a34ed75d4ffa'}}

    result = recognize(captcha_body['data'], 10)
    print(result)
