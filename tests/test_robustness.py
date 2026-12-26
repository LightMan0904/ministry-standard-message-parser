import json
import random
import unittest

from msgcheck.diagnostics import CODE_DESCRIPTIONS
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_raw_bytes
from msgcheck.render.jsonout import render_json
from msgcheck.render.text import render_text
from tests.builders import frame808


class RobustnessTests(unittest.TestCase):
    def test_deterministic_malformed_byte_streams_never_raise(self):
        rng = random.Random(20261226)
        cases = [b"", b"\x7e", b"\x7e" * 64, bytes(range(256)),
                 b"\x7e" + b"\x7d" * 300 + b"\x7e"]
        for _ in range(180):
            size = rng.randrange(0, 420)
            cases.append(bytes(rng.randrange(256) for _ in range(size)))
        # Mix in corrupted valid frames (more likely to enter deep decoders).
        for msg_id in (0x0200, 0x0102, 0x8103, 0x0702, 0x0801, 0x9205, 0x1205):
            base = bytearray(frame808(msg_id, bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))))
            for _ in range(8):
                b = bytearray(base)
                if len(b) > 3:
                    b[rng.randrange(1, len(b) - 1)] ^= 1 << rng.randrange(8)
                cases.append(bytes(b))
        for proto in ("auto", "jt808", "legacy"):
            for wire in cases:
                r = decode_sources([load_raw_bytes("fuzz", wire)], protocol=proto)
                self.assertIn(r.exit_code, (0, 1, 2, 3))
                # Both renderers must accept every report.
                render_text(r, summary=False, full=False, color=False)
                json.loads(render_json(r, indent=None))

    def test_json_is_deterministic_pure_and_serializable(self):
        wire = frame808(0x0102, b"ok", version="2013") + frame808(0x0002, b"", version="2019", serial=2)
        r = decode_sources([load_raw_bytes("det", wire)], protocol="jt808")
        a = render_json(r)
        b = render_json(decode_sources([load_raw_bytes("det", wire)], protocol="jt808"))
        self.assertEqual(a, b)
        self.assertFalse(a.lstrip().startswith("\x1b"))
        obj = json.loads(a)
        self.assertEqual(obj["schema_version"], 1)
        self.assertEqual(obj["exit_code"], r.exit_code)
        self.assertEqual(len(obj["frames"]), 2)
        self.assertTrue(all("wire_map" not in f["metadata"] for f in obj["frames"]))

    def test_every_emitted_diagnostic_code_has_canonical_description(self):
        rng = random.Random(7)
        seen = set()
        wires = [frame808(0x0102, b"ok"), frame808(0x0200, b"\x00" * 20),
                 b"\x7e\x7d\x05\x7e", b"\x7e" + b"\x00" * 14 + b"\x7e"]
        wires += [bytes(rng.randrange(256) for _ in range(40)) for _ in range(30)]
        for proto in ("auto", "jt808", "legacy"):
            for w in wires:
                r = decode_sources([load_raw_bytes("codes", w)], protocol=proto)
                for d in r.diagnostics + [d for f in r.frames for d in f.diagnostics] + [d for g in r.groups for d in g.diagnostics]:
                    seen.add(d.code)
                    self.assertIn(d.code, CODE_DESCRIPTIONS)


if __name__ == "__main__":
    unittest.main()

