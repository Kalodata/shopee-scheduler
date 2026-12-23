"""只检查历史邮件的发件人和主题，不提取或保存验证码。"""
import re
import imaplib
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

PLATFORM_WORDS = {"shopee": "shopee", "ins": "instagram", "tiktok": "tiktok", "facebook": "facebook"}
DOMAINS = {
    "shopee": ("shopee.com", "shopee.sg", "shopee.tw", "shopee.vn", "shopee.ph", "shopee.com.my", "shopee.co.id", "shopee.co.th", "shopee.com.br"),
    "ins": ("instagram.com",),
    "tiktok": ("tiktok.com",),
    "facebook": ("facebookmail.com", "facebook.com", "fb.com"),
}
META_DOMAINS = ("facebookmail.com", "meta.com", "metamail.com")
VERIFY = re.compile(r"verif|confirmation|confirm (?:your )?(?:email|account)|security code|login code|sign[ -]?up|registration|registered|account created|验证码|驗證碼|注册|註冊|确认邮箱|確認郵箱|mã xác|kode verifikasi|código de (?:verif|confirma)|รหัสยืนยัน", re.I)


def domain_matches(domain, roots):
    return any(domain == root or domain.endswith('.' + root) for root in roots)


def matches(platform, sender, subject):
    address = parseaddr(sender)[1].lower()
    domain = address.rsplit('@', 1)[-1]
    subject = subject.lower()
    own = domain_matches(domain, DOMAINS[platform])
    shared = platform in ('ins', 'facebook') and domain_matches(domain, META_DOMAINS)
    if shared:
        if PLATFORM_WORDS[platform] not in subject and not (platform == 'facebook' and subject.startswith('fb-')):
            return False
    elif not own:
        return False
    if platform == 'facebook' and 'instagram' in subject and 'facebook' not in subject:
        return False
    if VERIFY.search(subject):
        return True
    if re.search(r'\bcode\b', subject) and re.search(r'(?<![0-9])[0-9]{4,8}(?![0-9])', subject):
        return not re.search(r'discount|coupon|promo|offer|优惠|折扣', subject)
    word = PLATFORM_WORDS[platform]
    return bool(re.search(r'\bwelcome to\s+' + word + r'\b', subject) or ('欢迎' in subject and word in subject))


def scan_imap(client):
    found = set()
    complete = True
    try:
        typ, folders = client.list()
        if typ != 'OK':
            return {'platforms': [], 'complete': False}
        for entry in folders:
            if not isinstance(entry, bytes):
                complete = False
                continue
            if b'\\Noselect' in entry:
                continue
            parts = re.match(rb'\([^)]*\) (?:"[^"]*"|NIL) (.*)', entry)
            if not parts:
                complete = False
                continue
            typ, _ = client.select(parts.group(1), readonly=True)
            if typ != 'OK':
                complete = False
                continue
            for platform, word in PLATFORM_WORDS.items():
                if platform in found:
                    continue
                typ, data = client.uid('SEARCH', None, f'(OR FROM "{word}" SUBJECT "{word}")')
                if typ != 'OK':
                    complete = False
                    continue
                ids = data[0].split() if data and data[0] else []
                for start in range(0, len(ids), 100):
                    typ, headers = client.uid('FETCH', b','.join(ids[start:start+100]), '(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])')
                    if typ != 'OK':
                        complete = False
                        continue
                    for item in headers:
                        if isinstance(item, tuple) and isinstance(item[1], bytes):
                            mail = BytesParser(policy=policy.default).parsebytes(item[1])
                            if matches(platform, str(mail.get('From', '')), str(mail.get('Subject', ''))):
                                found.add(platform)
                                break
                    if platform in found:
                        break
            if len(found) == len(PLATFORM_WORDS):
                break
    except (OSError, imaplib.IMAP4.error):
        complete = False
    return {'platforms': sorted(found), 'complete': complete}


def scan_graph(access_token, request_json):
    found = set()
    complete = True
    for platform, word in PLATFORM_WORDS.items():
        url = 'https://graph.microsoft.com/v1.0/me/messages'
        params = {'$search': '"' + word + '"', '$top': 100, '$select': 'from,subject'}
        for page in range(10):
            data = request_json('GET', url, params=params, headers={'Authorization': 'Bearer ' + access_token})
            for mail in data.get('value', []):
                sender = (mail.get('from') or {}).get('emailAddress', {}).get('address', '')
                if matches(platform, sender, mail.get('subject', '')):
                    found.add(platform)
                    break
            if platform in found:
                break
            url = data.get('@odata.nextLink')
            if not url:
                break
            if not url.startswith('https://graph.microsoft.com/v1.0/'):
                complete = False
                break
            params = None
        else:
            complete = False
    return {'platforms': sorted(found), 'complete': complete}
