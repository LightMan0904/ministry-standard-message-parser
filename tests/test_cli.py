import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from msgcheck import VERSION
from tests.builders import frame808

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "frame_check.py"


def run_cli(args, input_bytes=None):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["NO_COLOR"] = "1"
    return subprocess.run([sys.executable, "-B", str(ENTRY)] + list(args),
                          input=input_bytes, capture_output=True, env=env,
                          cwd=str(ROOT), timeout=30)


class CliContractTests(unittest.TestCase):
    def test_old_format_valid_summary_and_colour_free(self):
        from msgcheck.samples import sample_legacy_log
        r = run_cli(["-q", "--no-color", sample_legacy_log()])
        out = r.stdout.decode("utf-8")
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        self.assertIn("私有格式命令/反馈包", out)
        self.assertNotIn("\x1b[", out)

    def test_valid_jt808_exit0_and_json_is_pure(self):
        wire = frame808(0x0002, b"")
        text = wire.hex().upper()
        r = run_cli(["-q", text])
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        self.assertIn("终端心跳", r.stdout.decode("utf-8"))
        rj = run_cli(["--json", "--protocol", "jt808", text])
        self.assertEqual(rj.returncode, 0, rj.stderr.decode("utf-8", "replace"))
        self.assertFalse(rj.stderr)
        obj = json.loads(rj.stdout.decode("utf-8"))
        # Default JSON is the new semantic contract; raw v1 stays available.
        self.assertEqual(obj["schema_version"], 2)
        self.assertEqual(obj["tool"]["version"], VERSION)
        self.assertEqual(obj["events"][0]["integrity"], "pass")
        self.assertEqual(obj["events"][0]["modeled"], False)  # heartbeat: structural only in v0.9.0
        raw_v1 = obj["evidence"]["raw_report"]
        self.assertEqual(raw_v1["schema_version"], 1)
        self.assertEqual(raw_v1["frames"][0]["integrity"], "pass")
        self.assertEqual(raw_v1["frames"][0]["body"], "full")
        self.assertNotIn(b"\x1b[", rj.stdout)
        self.assertTrue(rj.stdout.lstrip().startswith(b"{"))
        r1 = run_cli(["--json", "--json-version", "1", "--protocol", "jt808", text])
        old = json.loads(r1.stdout.decode("utf-8"))
        self.assertEqual(old["schema_version"], 1)
        self.assertEqual(old["frames"][0]["integrity"], "pass")

    def test_exit1_bad_checksum(self):
        r = run_cli(["--protocol", "jt808", frame808(0x0002, b"", bad_checksum=True).hex()])
        self.assertEqual(r.returncode, 1)
        out = r.stdout.decode("utf-8")
        self.assertIn("异或校验计算", out)
        self.assertIn(f"V{VERSION}", out)
        self.assertIn("0/1 帧完整通过", out)
        self.assertIn("1 项确定错误", out)
        detail = run_cli(["--detail", "--protocol", "jt808", frame808(0x0002, b"", bad_checksum=True).hex()])
        self.assertEqual(detail.returncode, 1)
        self.assertIn("FRAME_CHECKSUM_MISMATCH", detail.stdout.decode("utf-8"))

    def test_exit3_valid_but_vendor_unsupported(self):
        r = run_cli(["--protocol", "jt808", "--json", frame808(0xE001, b"\x01\x02").hex()])
        self.assertEqual(r.returncode, 3)
        obj = json.loads(r.stdout.decode("utf-8"))
        self.assertEqual(obj["schema_version"], 2)
        self.assertEqual(obj["evidence"]["raw_report"]["exit_code"], 3)
        self.assertEqual(obj["events"][0]["integrity"], "pass")
        self.assertEqual(obj["events"][0]["body"], "unsupported")
        self.assertTrue(any(u["code"] == "semantic.not_modeled" for u in obj["unknowns"]))
        raw_v1 = json.loads(run_cli(["--json", "--json-version", "1", frame808(0xE001, b"\x01\x02").hex()]).stdout.decode("utf-8"))
        self.assertEqual(raw_v1["exit_code"], 3)
        self.assertEqual(raw_v1["frames"][0]["integrity"], "pass")
        self.assertEqual(raw_v1["frames"][0]["body"], "unsupported")

    def test_exit2_garbage_and_missing_file(self):
        r = run_cli(["-q", "2026-12-26 INFO nothing here"])
        self.assertEqual(r.returncode, 2)
        r2 = run_cli(["-f", str(ROOT / "definitely-missing-never.txt")])
        self.assertEqual(r2.returncode, 2)
        self.assertIn("输入提示", r2.stdout.decode("utf-8"))
        self.assertIn("无法读取输入文件", r2.stdout.decode("utf-8"))
        self.assertFalse(any("程序" not in p.parts for p in ROOT.rglob("*.pyc")))

    def test_stdin_text_and_raw_file(self):
        wire = frame808(0x0002, b"", version="2019")
        r = run_cli(["-q", "--protocol", "jt808", "--version", "2019"],
                    input_bytes=(wire.hex() + "\n").encode("ascii"))
        self.assertEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace"))
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "raw capture.bin"
            p.write_bytes(wire)
            rr = run_cli(["--raw", "-f", str(p), "--protocol", "jt808", "-q"])
            self.assertEqual(rr.returncode, 0, rr.stdout.decode("utf-8", "replace"))
            self.assertIn("jt808-2019/2019", rr.stdout.decode("utf-8"))

    def test_usage_errors_exit2(self):
        for args in (["--protocol", "legacy", "--version", "2019", "7E"],
                     ["--json", "-q", "7E"],
                     ["--raw", "7E"]):
            r = run_cli(args)
            self.assertEqual(r.returncode, 2, args)

    def test_help_and_version_are_neutral_and_available(self):
        h = run_cli(["--help"])
        self.assertEqual(h.returncode, 0)
        self.assertIn("1078", h.stdout.decode("utf-8"))
        v = run_cli(["--app-version"])
        self.assertEqual(v.returncode, 0)
        self.assertIn("报文校验解析工具", v.stdout.decode("utf-8"))
        self.assertIn(f"V{VERSION}", v.stdout.decode("utf-8"))

    def test_default_brief_is_human_first_on_old_format(self):
        from msgcheck.samples import sample_legacy_log
        r = run_cli(["--no-color", sample_legacy_log()])
        self.assertEqual(r.returncode, 0)
        out = r.stdout.decode("utf-8")
        self.assertIn("核对摘要", out)
        self.assertIn(f"V{VERSION}", out)
        self.assertIn("仅结构解码", out)
        self.assertIn("私有格式命令/反馈包", out)
        self.assertNotIn("解码后帧内偏移", out)
        self.assertLess(len(out), 2200)


if __name__ == "__main__":
    unittest.main()
