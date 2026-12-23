def requests_proxies(proxy):
    return {"http": proxy, "https": proxy} if proxy else None
