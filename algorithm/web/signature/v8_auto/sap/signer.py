"""SAP 请求头签名。只负责加载现有 sap.js 和调用它的签名入口。"""
import copy
import json
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .v8rt import Runtime

DIRECTORY = Path(__file__).resolve().parent


class SapSigner:
    def __init__(self, origin, profile=None):
        if profile is None:
            profile = json.loads((DIRECTORY / "profile.json").read_text())
        else:
            # 调用方传入同一套设备指纹，避免 SAP 与 a0 环境不一致。
            profile = copy.deepcopy(profile)
        profile.setdefault("page", {})["scripts"] = [origin]
        profile.setdefault("surface", {}).setdefault("window", {})["location"] = {
            "href": origin + "/", "origin": origin}
        self.runtime = Runtime(profile=profile, budget=15.0, script_timeout=20.0,
                               real_fetch=False, debug=False)
        self.session = self.runtime.session()
        self.load_sdk()

    def wait_until(self, expression):
        start = time.perf_counter()
        while time.perf_counter() - start < 3:
            self.session.drain(timeout=0.05)
            if self.session.eval(expression):
                return

    def load_sdk(self):
        self.session.eval("globalThis.self = globalThis; globalThis.mfeModules = [];")
        self.session.run_file(str(DIRECTORY / "sdk/sap.js"))
        self.wait_until("globalThis.mfeModules.length > 0")
        self.session.eval("""
            (function () {
                var list = globalThis.mfeModules;
                globalThis.__mfeMods = {};
                for (var i = 0; i < list.length; i++) {
                    var entry = list[i];
                    if (entry && typeof entry[2] === 'function') {
                        var runtime = {
                            setModule: function (name, module) { globalThis.__mfeMods[name] = module; },
                            get: function () { return null; },
                            register: function () {}
                        };
                        try { entry[2](runtime)(); }
                        catch (error) { globalThis.__mfeErr = String(error); }
                    }
                }
            })()
        """)
        self.wait_until("Object.keys(globalThis.__mfeMods).length > 0")
        self.session.eval("""
            (function () {
                globalThis.__sapSign = null;
                var modules = globalThis.__mfeMods;
                for (var name in modules) {
                    var module = modules[name] && modules[name].default;
                    if (module && typeof module.generateSignEntry === 'function') {
                        globalThis.__sapSign = module.generateSignEntry.bind(module);
                        break;
                    }
                }
            })()
        """)
        if self.session.eval("typeof globalThis.__sapSign !== 'function'"):
            raise RuntimeError("SAP SDK 没有导出 generateSignEntry")

    def sign(self, url, method="GET", body=None):
        # 签名 URL 去掉 query；POST 请求体必须与实际发送的字符串完全一致。
        parsed = urlsplit(url)
        sign_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
        self.session.eval("globalThis.__signUrl = " + json.dumps(sign_url))
        if method.upper() == "POST":
            self.session.eval("globalThis.__signBody = " + json.dumps(body or ""))
            text = self.session.eval("""
                JSON.stringify(globalThis.__sapSign(
                    new Request(globalThis.__signUrl, {method: 'POST', body: globalThis.__signBody})))
            """)
        else:
            text = self.session.eval("JSON.stringify(globalThis.__sapSign(globalThis.__signUrl))")
        result = json.loads(text)
        return {"x-sap-ri": result["x-sap-ri"], "x-sap-sec": result["x-sap-sec"]}
