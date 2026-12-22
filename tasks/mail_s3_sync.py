"""
本地测试脚本：QQ邮箱附件扫描 → 上传S3（同步版）
测试 feishu_mail_hook.py 的完整功能，无需FastAPI、无分布式锁，直接同步执行
使用 aws login --profile kalowave 的凭证
飞书通知只保留：上传进度 + 上传完成
"""

import imaplib
import email
import re
import json
import mimetypes
import time
import os
import html as html_module
from datetime import datetime, timezone, timedelta, date
from email.header import decode_header
from urllib.parse import unquote
import traceback

import boto3
import requests
import httpx

# ====== 飞书通知 ======
FEISHU_WEBHOOK = os.getenv(
    "MAIL_S3_FEISHU_WEBHOOK",
    "https://open.feishu.cn/open-apis/bot/v2/hook/0984713d-e296-40c6-96c4-2c90bb4d202f",
)
NOTIFY_ON_EMPTY = os.getenv("MAIL_S3_NOTIFY_EMPTY", "0") == "1"


def notify(msg: str):
    print(f"[通知] {msg}")
    try:
        requests.post(FEISHU_WEBHOOK, json={
            "msg_type": "text",
            "content": {"text": f"<at user_id=\"ou_ae4ab09893560016dd58ee3ffbedf5b5\">Rolins</at>\n[邮件S3测试] {msg}"}
        }, timeout=10)
    except Exception as e:
        print(f"飞书通知失败: {e}")


# ====== 邮箱配置 ======
IMAP_HOST = "imap.qq.com"
IMAP_PORT = 993
EMAIL_ACCOUNT = "206006798@qq.com"
EMAIL_PASSWORD = "wrrprgagfylgcaie"

# 白名单发件人列表
TARGET_SENDERS = [
    "2591585859@qq.com",
    "345642419@qq.com",
    "zoey.zou@kalowave.com",
]
# 兜底：当天邮件附件大于此值（字节）也下载，不管发件人
FALLBACK_SIZE_THRESHOLD = 800 * 1024 * 1024  # 800MB

# ====== AWS 配置 ======
AWS_REGION = "ap-southeast-1"
AWS_S3_BUCKET = "kalowave.data.us"
AWS_S3_PREFIX = "amazon/amz_searchwords/"
PROCESSED_KEY = "amazon/amz_searchwords/_processed_uids.json"

s3 = boto3.client("s3", region_name=AWS_REGION)

EXCEL_EXTENSIONS = {".xls", ".xlsx", ".xlsm", ".xlsb", ".csv"}
EXCEL_CONTENT_TYPES = {
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-excel.sheet.macroEnabled.12",
    "text/csv",
}


def get_this_thursday_str():
    """获取本周四的日期字符串（东八区）。无论今天周几都取本周四。"""
    tz = timezone(timedelta(hours=8))
    now = datetime.now(tz)
    days_diff = 3 - now.weekday()  # 0=周一, 3=周四, 6=周日
    thursday = now + timedelta(days=days_diff)
    return thursday.strftime("%Y%m%d")


def get_s3_key(index: int = 0, original_filename: str = ""):
    """生成S3路径: amazon/amz_searchwords/partition_day=20260626/stg_amz_searchwords_20260626.xls"""
    thursday = get_this_thursday_str()
    ext = ""
    if original_filename and "." in original_filename:
        ext = "." + original_filename.rsplit(".", 1)[-1]
    suffix = f"_{index}" if index > 0 else ""
    return f"{AWS_S3_PREFIX}partition_day={thursday}/stg_amz_searchwords_{thursday}{suffix}{ext}"


def _is_excel(filename: str, content_type: str) -> bool:
    if filename:
        ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if ext in EXCEL_EXTENSIONS:
            return True
    if content_type:
        ct = content_type.split(";")[0].strip().lower()
        if ct in EXCEL_CONTENT_TYPES:
            return True
    return False


def decode_mime_header(header_value: str) -> str:
    if not header_value:
        return ""
    parts = decode_header(header_value)
    decoded = []
    for content, charset in parts:
        if isinstance(content, bytes):
            decoded.append(content.decode(charset or "utf-8", errors="ignore"))
        else:
            decoded.append(content)
    return "".join(decoded)


# ====== 已处理UID ======
_processed_uids: set = set()


def load_processed_uids():
    global _processed_uids
    try:
        resp = s3.get_object(Bucket=AWS_S3_BUCKET, Key=PROCESSED_KEY)
        data = json.loads(resp["Body"].read())
        _processed_uids = set(data)
        print(f"从S3加载已处理UID: {len(_processed_uids)} 条")
    except s3.exceptions.NoSuchKey:
        _processed_uids = set()
        print("S3无历史记录，首次运行")
    except Exception as e:
        print(f"加载已处理UID失败: {e}")
        _processed_uids = set()


def save_processed_uids():
    """合并保存：先读取S3最新数据，合并后再写入，防止多进程覆盖"""
    try:
        existing = set()
        try:
            resp = s3.get_object(Bucket=AWS_S3_BUCKET, Key=PROCESSED_KEY)
            existing = set(json.loads(resp["Body"].read()))
        except Exception:
            pass
        merged = existing | _processed_uids
        s3.put_object(
            Bucket=AWS_S3_BUCKET,
            Key=PROCESSED_KEY,
            Body=json.dumps(list(merged)),
            ContentType="application/json",
        )
        print(f"已保存UID记录: {len(merged)} 条")
    except Exception as e:
        print(f"保存UID失败: {e}")


# ====== 网易云附件下载 ======
def get_download_url(linkKey):
    headers = {
        "accept": "application/json, text/plain, */*",
        "accept-language": "zh-CN,zh;q=0.9",
        "browserfp": "75af2534b05fa444bd38d93a287e4aaf_v1",
        "cache-control": "no-cache",
        "content-type": "application/json;charset=UTF-8",
        "origin": "https://dashi.163.com",
        "pragma": "no-cache",
        "priority": "u=1, i",
        "referer": "https://dashi.163.com/html/cloud-attachment-download/?key=djAyUTJvMFAvTGQ4cmgxTjBnZmp5KzJ2UT09",
        "sec-ch-ua": "\"Google Chrome\";v=\"149\", \"Chromium\";v=\"149\", \"Not)A;Brand\";v=\"24\"",
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": "\"Windows\"",
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
    }
    cookies = {
        "nts_mail_user": "L206006798@163.com:-1:1",
        "_ga": "GA1.1.1609886440.1768641304",
        "_ga_EPDQHDTJH5": "GS2.1.s1768790068$o2$g0$t1768790068$j60$l0$h0",
        "NTES_P_UTID": "pArVCsZ93nGguzJKl5qoGDMR6CPjHgwg|1768878157",
        "P_INFO": "l206006798@163.com|1768878157|1|mail163|00&99|null&null&null#zhj&330100#10#0#0|&0||l206006798@163.com"
    }
    url = "https://dashi.163.com/filehub-master/file/dl/prepare2"
    data = json.dumps({"fid": "", "linkKey": linkKey}, separators=(',', ':'))
    response = requests.post(url, headers=headers, cookies=cookies, data=data)
    print(f"网易云附件响应: {response.json()}")
    if response.status_code == 200:
        return response.json()['result']['downloadUrl']
    raise Exception("获取163邮箱下载地址失败")


# ====== IMAP 扫描 ======
def fetch_attachments():
    """连接IMAP：白名单发件人 + 兜底当天大附件（都执行，和正式脚本一致）"""
    results = []

    try:
        mail = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT)
        mail.login(EMAIL_ACCOUNT, EMAIL_PASSWORD)
        mail.select("INBOX")
        print("IMAP登录成功")

        # 第一优先级：白名单发件人
        whitelist_uids = []
        for sender in TARGET_SENDERS:
            status, data = mail.uid('search', None, f'(FROM "{sender}")')
            if status == "OK" and data[0]:
                uids_found = data[0].split()
                print(f"白名单 {sender}: 找到 {len(uids_found)} 封, 最近10封UID={[u.decode() for u in uids_found[-10:]]}")
                whitelist_uids.extend(uids_found[-10:])
            else:
                print(f"白名单 {sender}: 无邮件")

        # 过滤掉已处理的
        new_whitelist_uids = [uid for uid in whitelist_uids if uid.decode() not in _processed_uids]
        print(f"白名单新邮件: {len(new_whitelist_uids)} 封, 已处理UID数: {len(_processed_uids)}")

        if new_whitelist_uids:
            print(f"白名单发件人有 {len(new_whitelist_uids)} 封新邮件")
            results = _process_uids(mail, new_whitelist_uids, require_large=False)

        # 兜底：扫描当天所有邮件，找大附件（无论白名单是否有新邮件都执行）
        processed_uid_strs = {uid.decode() for uid in whitelist_uids} | _processed_uids
        today_imap = date.today().strftime("%d-%b-%Y")
        print(f"兜底扫描当天邮件，SINCE {today_imap}")
        status, data = mail.uid('search', None, f'(SINCE "{today_imap}")')
        if status == "OK" and data[0]:
            today_uids = data[0].split()[-20:]
            new_today_uids = [uid for uid in today_uids if uid.decode() not in processed_uid_strs]
            if new_today_uids:
                print(f"当天有 {len(new_today_uids)} 封未处理非白名单邮件，检查大附件")
                results.extend(_process_uids(mail, new_today_uids, require_large=True))
            else:
                print("当天无新的非白名单邮件")
        else:
            print("当天无邮件")

        mail.logout()

    except Exception as e:
        print(f"IMAP连接失败: {e}")
        traceback.print_exc()

    return results


def _process_uids(mail, uid_list, require_large: bool):
    """处理邮件UID列表，require_large=True时只取大于800MB的附件"""
    results = []

    for uid in uid_list:
        uid_str = uid.decode()
        if uid_str in _processed_uids:
            continue

        status, msg_data = mail.uid('fetch', uid, "(RFC822)")
        if status != "OK":
            continue

        msg = email.message_from_bytes(msg_data[0][1])
        subject = decode_mime_header(msg.get("Subject", ""))
        sender_addr = msg.get("From", "").lower()
        print(f"处理邮件: {subject} (from: {sender_addr})")

        # 先尝试标准附件（只取第一个）
        found = False
        for part in msg.walk():
            if found:
                break
            content_type = part.get_content_type()
            if content_type in ("text/plain", "text/html", "multipart/mixed", "multipart/alternative", "multipart/related"):
                continue

            filename = part.get_filename()
            if filename:
                filename = decode_mime_header(filename)
            else:
                ext = content_type.split("/")[-1] if content_type else "bin"
                filename = f"attachment_{uid_str}.{ext}"

            file_bytes = part.get_payload(decode=True)
            if file_bytes:
                if require_large and len(file_bytes) < FALLBACK_SIZE_THRESHOLD:
                    continue
                results.append({"filename": filename, "content": file_bytes})
                print(f"提取附件: {filename} ({len(file_bytes)} bytes)")
                found = True

        # 没有标准附件，从HTML提取超大附件下载链接
        if not found:
            for part in msg.walk():
                if part.get_content_type() == "text/html":
                    html_body = part.get_payload(decode=True)
                    if html_body:
                        html_str = html_body.decode("utf-8", errors="ignore")
                        html_str_unescaped = html_module.unescape(html_str)
                        # QQ超大附件
                        links = re.findall(r'href="(https?://[^"]*(?:mail\.qq\.com|qq\.com)[^"]*download[^"]*)"', html_str_unescaped, re.IGNORECASE)
                        if not links:
                            links = re.findall(r'href="(https?://[^"]*ftn[^"]*)"', html_str_unescaped, re.IGNORECASE)
                        # 网易云附件
                        if not links:
                            links = re.findall(r'href="(https?://[^"]*(?:163\.com|126\.com|yeah\.net)[^"]*(?:download|attach|cloud)[^"]*)"', html_str_unescaped, re.IGNORECASE)
                        # 更宽泛兜底：任何带"下载"文字的链接
                        if not links:
                            links = re.findall(r'href="(https?://[^"]+)"[^>]*>[^<]*(?:下载|Download)[^<]*<', html_str_unescaped, re.IGNORECASE)
                        if links:
                            link = html_module.unescape(links[0])
                            if require_large:
                                print(f"兜底发现超大附件链接，待检查大小: {link[:80]}")
                                results.append({"filename": subject or f"attachment_{uid_str}", "download_url": link, "check_size": True})
                            else:
                                print(f"发现超大附件链接: {link[:80]}")
                                results.append({"filename": subject or f"attachment_{uid_str}", "download_url": link})
                            found = True
                    break

        if found:
            # 有附件的邮件，UID随附件数据一起返回，上传成功后再标记
            results[-1]["uid"] = uid_str
        else:
            # 没有附件的邮件，直接标记为已处理
            _processed_uids.add(uid_str)
            save_processed_uids()

    return results


# ====== S3 上传（同步） ======
def upload_to_s3(attachments):
    uploaded = []

    for idx, att in enumerate(attachments):
        original_filename = att.get("filename", "")

        if "download_url" in att:
            url = att["download_url"]
            download_url_base = url.replace("func=3", "func=4") if "func=3" in url else url

            max_retries = 3
            for attempt in range(1, max_retries + 1):
                download_url = download_url_base

                # 网易云附件需要每次重试都重新获取下载链接（可能会过期）
                if "163.com" in download_url or "126.com" in download_url or "yeah.net" in download_url:
                    key_match = re.search(r'[?&]key=([^&]+)', download_url)
                    if key_match:
                        key_param = key_match.group(1)
                        download_url = get_download_url(key_param)

                try:
                    with httpx.Client(follow_redirects=True, timeout=None) as client:
                        with client.stream("GET", download_url) as resp:
                            if resp.status_code != 200:
                                print(f"下载失败，状态码: {resp.status_code}")
                                break

                            resp_content_type = resp.headers.get("content-type", "").lower()
                            if "text/html" in resp_content_type:
                                print("下载返回HTML页面（链接可能已过期），跳过")
                                break

                            content_length = int(resp.headers.get("content-length", 0))
                            if att.get("check_size") and content_length < FALLBACK_SIZE_THRESHOLD:
                                print(f"兜底附件大小 {content_length / 1024 / 1024:.1f} MB < 800MB，永久跳过")
                                if att.get("uid"):
                                    _processed_uids.add(att["uid"])
                                    save_processed_uids()
                                break

                            cd = resp.headers.get("content-disposition", "")
                            if "filename" in cd:
                                match = re.search(r"filename\*=(?:UTF-8''|utf-8'')(.+?)(?:;|$)", cd, re.IGNORECASE)
                                if match:
                                    original_filename = unquote(match.group(1).strip())
                                else:
                                    match = re.search(r'filename="?([^";]+)"?', cd, re.IGNORECASE)
                                    if match:
                                        original_filename = match.group(1).strip()

                            if original_filename and "." not in original_filename:
                                ct = resp.headers.get("content-type", "").split(";")[0].strip()
                                ext = mimetypes.guess_extension(ct) or ""
                                if ext:
                                    original_filename = original_filename + ext

                            if att.get("check_size") and not _is_excel(original_filename, resp.headers.get("content-type", "")):
                                print(f"兜底非Excel格式，永久跳过: {original_filename}")
                                if att.get("uid"):
                                    _processed_uids.add(att["uid"])
                                    save_processed_uids()
                                break

                            s3_key = get_s3_key(idx, original_filename)
                            content_length = int(resp.headers.get("content-length", 0))
                            print(f"开始流式上传 (第{attempt}次): {s3_key} (预计 {content_length / 1024 / 1024:.1f} MB)")

                            mpu = s3.create_multipart_upload(Bucket=AWS_S3_BUCKET, Key=s3_key)
                            upload_id = mpu["UploadId"]
                            parts = []
                            part_number = 1
                            chunk_size = 10 * 1024 * 1024
                            buffer = b""
                            total_uploaded = 0
                            last_notified_pct = 0

                            try:
                                for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                                    buffer += chunk
                                    while len(buffer) >= chunk_size:
                                        part_data = buffer[:chunk_size]
                                        buffer = buffer[chunk_size:]
                                        part_resp = s3.upload_part(
                                            Bucket=AWS_S3_BUCKET,
                                            Key=s3_key,
                                            UploadId=upload_id,
                                            PartNumber=part_number,
                                            Body=part_data,
                                        )
                                        parts.append({"ETag": part_resp["ETag"], "PartNumber": part_number})
                                        total_uploaded += len(part_data)
                                        if content_length > 0:
                                            pct = total_uploaded * 100 // content_length
                                            print(f"  进度: {pct}%")
                                            if pct >= last_notified_pct + 25:
                                                last_notified_pct = pct // 25 * 25
                                                notify(f"上传进度: {original_filename} — {last_notified_pct}% ({total_uploaded / 1024 / 1024:.0f}/{content_length / 1024 / 1024:.0f} MB)")
                                        part_number += 1

                                if buffer:
                                    part_resp = s3.upload_part(
                                        Bucket=AWS_S3_BUCKET,
                                        Key=s3_key,
                                        UploadId=upload_id,
                                        PartNumber=part_number,
                                        Body=buffer,
                                    )
                                    parts.append({"ETag": part_resp["ETag"], "PartNumber": part_number})
                                    total_uploaded += len(buffer)

                                s3.complete_multipart_upload(
                                    Bucket=AWS_S3_BUCKET,
                                    Key=s3_key,
                                    UploadId=upload_id,
                                    MultipartUpload={"Parts": parts},
                                )
                                uploaded.append(f"{s3_key} ({total_uploaded / 1024 / 1024:.1f} MB)")
                                print(f"上传成功: {s3_key} ({total_uploaded / 1024 / 1024:.1f} MB)")
                                if att.get("uid"):
                                    _processed_uids.add(att["uid"])
                                    save_processed_uids()
                                break  # 上传成功，跳出重试循环

                            except Exception as e:
                                s3.abort_multipart_upload(Bucket=AWS_S3_BUCKET, Key=s3_key, UploadId=upload_id)
                                print(f"第{attempt}次下载/上传失败: {e}")
                                traceback.print_exc()
                                if attempt < max_retries:
                                    wait_sec = attempt * 30
                                    time.sleep(wait_sec)

                except Exception as e:
                    print(f"第{attempt}次连接失败: {e}")
                    traceback.print_exc()
                    if attempt < max_retries:
                        wait_sec = attempt * 30
                        time.sleep(wait_sec)

        else:
            s3_key = get_s3_key(idx, original_filename)
            file_size_kb = len(att["content"]) / 1024
            print(f"直传小附件: {original_filename} ({file_size_kb:.1f} KB) → {s3_key}")
            s3.put_object(Bucket=AWS_S3_BUCKET, Key=s3_key, Body=att["content"])
            uploaded.append(f"{s3_key} ({file_size_kb:.1f} KB)")
            if att.get("uid"):
                _processed_uids.add(att["uid"])
                save_processed_uids()

    if uploaded:
        thursday = get_this_thursday_str()
        thursday_dash = f"{thursday[:4]}-{thursday[4:6]}-{thursday[6:]}"
        progress_key = f"amazon/amz_searchwords/daily.task/partition_day={thursday_dash}/progress.json"
        s3.put_object(Bucket="kalowave.data.us", Key=progress_key, Body=b"", ContentType="application/json")
        print(f"已写入完成标识: s3://kalowave.data.us/{progress_key}")
        notify(f"全部上传完成（{len(uploaded)} 个文件）：\n" + "\n".join(uploaded))

    return uploaded


# ====== 主入口 ======
if __name__ == "__main__":
    print("=" * 60)
    print("本地邮件S3测试脚本（同步版）")
    print("=" * 60)

    print("\n[1/3] 测试AWS凭证...")
    try:
        sts = boto3.client("sts", region_name=AWS_REGION)
        identity = sts.get_caller_identity()
        print(f"  AWS身份: {identity['Arn']}")
        print(f"  Account: {identity['Account']}")
    except Exception as e:
        print(f"  AWS凭证无效: {e}")
        print("  请先运行: aws login --profile kalowave")
        exit(1)

    print("\n[2/3] 加载已处理UID...")
    load_processed_uids()
    print(f"  已处理UID数: {len(_processed_uids)}")

    print("\n[3/3] 扫描邮箱并上传...")
    attachments = fetch_attachments()

    if not attachments:
        print("\n未发现新附件")
        if NOTIFY_ON_EMPTY:
            notify("定时扫描完成，未发现新附件")
    else:
        print(f"\n发现 {len(attachments)} 个附件，开始上传S3...")
        uploaded = upload_to_s3(attachments)
        print(f"\n完成！上传了 {len(uploaded)} 个文件")

    print("\n测试结束")
