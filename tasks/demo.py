"""只演示计算签名，不读写文件、不发请求；修改下面的 URL/body 即可。"""

from algorithm import sign
import requests


headers = {
    "accept": "application/json",
    "accept-language": "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "af-ac-enc-dat": "bdf272db82b3a810",
    "af-ac-enc-sz-token": "HOxQ0qiRG7v0vRzwXgKvdA==|Abrqh9ybyayWfecwpftxAUiB0Di4fyQ82+/nFFUH+bLAJBdP1pdkp48hVk0sV3xadLPGwj7/w2I=|c5duejVCYe0A/2JQ|08|3",
    "authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJjcmVhdGVfdGltZSI6MTc5MzY5OTI2OCwiaWQiOiJhMGExNjI4MS1kNzZiLTExZjEtYmJiNC1kYWI4ZmQ3Nzk2NWMiLCJzcGNfY25zY19zZXNzaW9uIjoiIiwic3BjX3NjX3Nlc3Npb24iOiIiLCJzcGNfc3QiOiJsdUl2SW1sU1pVNGtUZzJraUhwLXRBIn0.3seRzejsvdEWy7vHp4C4rveeHPLZvZuUQRsJEjf5-w8",
    "cache-control": "no-cache",
    "content-type": "application/json",
    "origin": "https://shopee.co.id",
    "pragma": "no-cache",
    "priority": "u=1, i",
    "re_policy": "[object Object]",
    "referer": "https://shopee.co.id/",
    "sec-ch-ua": "\"Not:A-Brand\";v=\"8\", \"Chromium\";v=\"156\", \"Google Chrome\";v=\"156\"",
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": "\"macOS\"",
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-site",
    "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
    # "x-sap-ri": "ce32f16ae49343281ea1673e1201ef981d41007fedc011cd3f65",
    # "x-sap-sec": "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",
    "x-shop-region": "ID",
    "x-sz-sdk-version": "1.12.46"
}
cookies = {
    "_sapid": "6ea048ec729451866bfd84ee480cc242767800ebcad3d136fdad7a81",
    "csrftoken": "xE7yGZsFDZRQzS7MaCVWGbGeId0F9O45",
    "ssr-tz": "Asia/Shanghai",
    "_QPWSDCXHZQA": "4b4cc66e-4f93-446d-9e06-2fac35bad2cd",
    "SPC_SEC_SI": "v1-Y3ZyUDlrU3E2a01QQ2dxeEP+AzpY5X8phjcwkQV04e5FGxfoHNorNFOIBfYjxFhfcLpjxw3QDkyQjyxT/pJdHVf5E/8VDIRGoguiSkuY05U=",
    "SPC_F": "dybbi0gnnXH9MHlKlp4JoETu0HOBzzBK",
    "REC_T_ID": "d641857f-5b28-11f1-a034-da1ecae2c8b9",
    "_gcl_au": "1.1.1885394550.1780036636",
    "SPC_SC_OFFLINE_TOKEN": "eyJkYXRhIjoiemUrSzBFeVF3ZWpNd1ZXS2t5YlJOVC9rcEpPeStZaVo2SlFJdVNZTDZ6ODlELzdDT3NFbTlITGtJSkJwWEg1cmpNUE9zbnlaNklLT2JvWis3djlzS3BxUUIvVWdxenNNdjVKclYva0lRYU1PRDNtSHBJN2c1QWhiTnlOL1BWL1NVMlVGVGY0MElnZXhqaGVtMjZwY2Rab1ZlTHp6eDJHSytXZU5aVmtzM3VUNkFBVUNodEVaUHBZSDJ0dm1NNlhSZjdPcnZ3UEVUbUtQM0FWMHhKTjVOUT09IiwiaXYiOiJZZFhLYWZkbVdXd1hpWVhIWGFuUk1RPT0iLCJzaWduIjoieVpiTldoNFIwVUU5VndoRi8xMmxrUG9RQTRnck9Pd1BBK2xPTlExZ3cvcHBnZDVVZ3FGMEN5cDNBMVBUK012S0hPcXR4Tks5bHB5ejF2TnIyOS9SQ1E9PSJ9",
    "SPC_SI": "a4sFagAAAAB0Rmg5Y2xTbf/1PAEAAAAAZUllaUkyMHY=",
    "shopee_webUnique_ccd": "bJOEpWvqe89RXHUqS%2FEdCA%3D%3D%7CbBeCOCmn7Nwne58kq%2BYvfiNq5P9T6J2t4hqoiInGZZgzTRzHmauOzITmOiI4cH2Dxrd2c%2BGL%2BXrx4wSpn7U%3D%7CN%2B38iYsMJJot8sH0%7C08%7C3",
    "ds": "93675130139a5e63dd0f2fd5f6277617",
    "_med": "refer",
    "REC7iLP4Q": "15a043ba-13c7-4a9e-a7a3-c3b25bc011f7",
    "SPC_R_T_ID": "hJsBeyjzW60dMKdgSXXy2zNt9tWtFkoNfNYhLyor5Enj9r1TA7uKTlCqyfa7NLqDDWrLBVBvwcQsRlJObKtc0MmBqIfowlvULA1WvBiX9bGEg+oNS4WpZFvMfa/18Gq3nJY3tkRjuEmoEQJ9FmcuwgMPM4Ii7GiB2x+ZJBGhHZE=",
    "SPC_R_T_IV": "UGQyR0FvM015YWVrT3Q2dA==",
    "SPC_T_ID": "hJsBeyjzW60dMKdgSXXy2zNt9tWtFkoNfNYhLyor5Enj9r1TA7uKTlCqyfa7NLqDDWrLBVBvwcQsRlJObKtc0MmBqIfowlvULA1WvBiX9bGEg+oNS4WpZFvMfa/18Gq3nJY3tkRjuEmoEQJ9FmcuwgMPM4Ii7GiB2x+ZJBGhHZE=",
    "SPC_T_IV": "UGQyR0FvM015YWVrT3Q2dA==",
    "AC_CERT_D": "gqRjZGVrxHeFomtpuDE0MjUxOmNhcHRjaGFfY29va2llX2tleaJrdtEAAaRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADMwcsomTnFkqURDotqXfoIqi8YJvUIt7QUvmeOPjBSajLCMl83kdGqbdlZ0lsoNBmrEonFbmuttKvAV5NapjaXBoZXJ0ZXh0xQLcAAAADL1tOWqBxZiXbKlYVNIvDxL9ZqO854XsZJGddwncrblVvTRrun2sN6uzYkWgI5osF5QdkaIA3SXQYlMKnejM8GEtUPe54gKxT3D3TrSKFGZo+J0dpjYSuV7k9rU0dI85Cq4Am5SqtqzYeAyC1SYj7V08chkgkmsJaed+Vc2xtPt9cyDKxq0BJpasDapPkrT11EFZgmjtwL3Zz/LguEkilyKGqfmG3sx24IE6vbpqeny+E84XSa3ICxTJoAdYDcKazZK9giMpiU/Lqi4+BFdju0G9seR87OKiCbhJhUseGK4PlYPIyqi/IEq9l2UFX4bS4uKju0GG5a01yNCnJA+u3eTYiI45TzHB5rFz9ah60kLgZKMjsiLjdYaF2jMjDTubKz/h1GKhgwmrpAz54OAJmSkpaoN/JungN3aitso1b9UVACD5n03qtRLG0jzupAxrh+spsVlL3LFKu7LgRI7kfCx88mNqzqyqM/NzpxwhXp8CuyG8IHPUnEtvDFZ4mh5IKygHCu69KepcPPtZiMs90pCO6Ov3kRixZAp0X9Oj46FCJ5huZ7iswyFp8jznVyJyRDz8Noz9BulDmYzG6EFEvxAFBkxON/eVcVGOvngWXaM42L9o9x1MFxnaxiDse3fMdYHBq8aw0RdLXDSSth4E2Wk/DmvglZxUvdIlAcTx4xsPN+sHziK9kMUDFVojL+spIGdm+bly1JKdo+d+u0ap1pYmTCw3bWNYjUlzfY9Q9d38e8wQrblxbF92hfhkpFrBK1wh5H0xtaRPI/qVpzA2qP9CL/PRhqI9/42A4eEPYaO7G2dHOQgPl/fp8MaApQsB89gQfFMlFcx1L4E0jFZc822MyW8RIx95Pg8WubSDssnrx6dCWfu5DJXHeTyD4ngt4/409PbVYaUoJUqI7akeRPZOCqihnWW/aS1qv+qUg5KWGzIJ5QBMRIjHDuBBenQfoC4NwwlGZVrz",
    "language": "id"
  }
url = 'https://id.xiapibuy.com/api/v4/search/search_items'
params = {
    "by": "relevancy",
    "extra_params": "{\"global_search_session_id\":\"gs-6d03ac5b-1980-4810-a076-0f273c278970\",\"search_session_id\":\"ss-3db439dc-37a2-4f99-b016-d78ecb7a9766\"}",
    "keyword": "tokowelco",
    "limit": "60",
    "newest": "0",
    "order": "desc",
    "page_type": "search",
    "scenario": "PAGE_GLOBAL_SEARCH",
    "source": "SRP",
    "version": "2",
    "view_session_id": "1d2a1d00-5b97-44ef-aa6e-188c5c491694"
}

get_headers = sign(url, method='GET', params=params)
print(get_headers)
headers.update(get_headers)
response = requests.get(url, headers=headers, cookies=cookies, params=params)

print(response.text)
print(response)