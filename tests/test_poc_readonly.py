"""POC 只读硬化：Python 侧与 Go 引擎同一套判据（双开关）。"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from modules.poc_engine import check_methods


def _tpl(method="GET", allow_mutating=None):
    req = {"method": method, "path": "/"}
    if allow_mutating is not None:
        req["allow_mutating"] = allow_mutating
    return {"id": "t", "requests": [req]}


class TestReadOnlyGuard(unittest.TestCase):
    def test_safe_methods_pass_by_default(self):
        for m in ("GET", "HEAD", "OPTIONS", "get", "head"):
            check_methods(_tpl(m))  # 不抛异常

    def test_write_method_rejected_by_default(self):
        for m in ("POST", "PUT", "PATCH", "DELETE", "TRACE"):
            with self.assertRaises(SystemExit) as cm:
                check_methods(_tpl(m))
            msg = str(cm.exception.code)
            self.assertIn(m, msg)
            self.assertIn("默认只读拒绝执行", msg)

    def test_template_declared_but_cli_not_passed(self):
        with self.assertRaises(SystemExit) as cm:
            check_methods(_tpl("POST", allow_mutating=True))
        self.assertIn("CLI 未加 --allow-mutating", str(cm.exception.code))

    def test_both_switches_pass(self):
        check_methods(_tpl("POST", allow_mutating=True), allow_mutating=True)

    def test_precheck_is_all_or_nothing(self):
        """前面有安全请求也不能先发：预检只看模板，任何一条越权就整份拒绝。"""
        tpl = {"id": "t", "requests": [
            {"method": "GET", "path": "/ok"},
            {"method": "POST", "path": "/bad"},
        ]}
        with self.assertRaises(SystemExit) as cm:
            check_methods(tpl)
        self.assertIn("requests[1]", str(cm.exception.code))

    def test_run_poc_refuses_before_any_request(self):
        """run_poc 默认只读：写方法模板在发请求前就退出，netutil.fetch 一次都不该被调用。"""
        import tempfile
        import modules.poc_engine as pe
        tpl = "id: t\nrequests:\n  - method: POST\n    path: /\n"
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
            f.write(tpl)
            path = f.name
        try:
            with mock.patch.object(pe.netutil, "fetch") as fetch:
                with self.assertRaises(SystemExit):
                    pe.run_poc("http://127.0.0.1:1", path)
                fetch.assert_not_called()
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
