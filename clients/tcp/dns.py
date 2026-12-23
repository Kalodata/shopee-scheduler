import requests

_SESSION = requests.Session()
_SESSION.trust_env = False
_SESSION.headers['Accept'] = 'application/dns-json'


def send_doh_request(url, *, proxy='', timeout=10):
    proxies = {'https': proxy, 'http': proxy} if proxy else None
    return _SESSION.get(url, proxies=proxies, timeout=timeout)
