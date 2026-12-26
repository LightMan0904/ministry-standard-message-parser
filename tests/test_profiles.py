import json
import unittest

from msgcheck.diagnostics import (
    DIRECTORY_ONLY, EXPERIMENTAL_COMBINATION, REFERENCE_ONLY, UNSUPPORTED_MESSAGE,
)
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_raw_bytes
from msgcheck.render.jsonout import render_json
from msgcheck.render.text import render_text
from tests.builders import frame808


def decode(msg_id, body, version="2013", profile="core", protocol="jt808"):
    wire = frame808(msg_id, body, version=version)
    return decode_sources([load_raw_bytes("profile-test", wire)], protocol=protocol,
                          profile=profile)


class ProfileIsolationTests(unittest.TestCase):
    def test_1078_ids_are_raw_in_core_and_decoded_only_when_selected(self):
        body = b"\x01\x01\x00\x01"  # 0x9102: channel, control, close type, switch stream
        core = decode(0x9102, body)
        self.assertEqual(core.frames[0].integrity, "pass")
        self.assertEqual(core.frames[0].body_status, "unsupported")
        self.assertEqual(core.exit_code, 3)
        self.assertTrue(core.frames[0].has_code(UNSUPPORTED_MESSAGE))
        self.assertFalse(any(d.code == REFERENCE_ONLY for d in core.frames[0].diagnostics))

        sig = decode(0x9102, body, profile="jt1078-signal")
        f = sig.frames[0]
        self.assertEqual((f.integrity, f.body_status), ("pass", "full"))
        self.assertTrue(f.has_code(REFERENCE_ONLY))
        self.assertEqual(sig.exit_code, 0)
        text = render_text(sig)
        self.assertIn("1078 报批稿参考", text)
        self.assertIn("非正式标准符合性", text)
        obj = json.loads(render_json(sig))
        self.assertEqual(obj["profile"], "jt1078-signal")
        self.assertEqual(obj["frames"][0]["schema_profile"], "jt1078-signal")
        self.assertTrue(any(d["code"] == REFERENCE_ONLY for d in obj["frames"][0]["diagnostics"]))

    def test_2019_envelope_with_1078_is_marked_experimental(self):
        sig = decode(0x9003, b"", version="2019", profile="jt1078-signal")
        f = sig.frames[0]
        self.assertEqual(f.envelope, "jt808-2019")
        self.assertEqual(f.version, "2019")
        self.assertEqual(f.body_status, "full")
        self.assertTrue(f.has_code(EXPERIMENTAL_COMBINATION))
        # No 2019 official base schema for this draft-only ID.
        core = decode(0x9003, b"", version="2019")
        self.assertEqual(core.frames[0].body_status, "unsupported")
        self.assertEqual(core.exit_code, 3)

    def test_draft_loss_rate_is_never_reinterpreted_as_verified_percent(self):
        sig = decode(0x9105, b"\x02\x32", profile="jt1078-signal")
        f = sig.frames[0]
        self.assertEqual(f.body_status, "full")
        # Last scalar field is raw 0x32=50 with a reference-only note; engine
        # must not claim measured packet loss.
        joined = " ".join((field.note or "") + " " + str(field.value) for field in f.fields)
        self.assertIn("口径", joined)
        self.assertNotIn("已验证丢包率", joined)

    def test_2019_directory_only_old_messages_not_decoded(self):
        for msg_id in (0x8301, 0x0301, 0x8302, 0x0302, 0x8303, 0x0303, 0x8304):
            r = decode(msg_id, b"\x01\x02\x03", version="2019")
            f = r.frames[0]
            self.assertEqual(f.integrity, "pass")
            self.assertEqual(f.body_status, "unsupported", hex(msg_id))
            self.assertTrue(f.has_code(DIRECTORY_ONLY), hex(msg_id))
            self.assertEqual(r.exit_code, 3)
            # Under the old profile the same ID may be decoded by its real schema.
            old = decode(msg_id, b"\x01\x02", version="2013")
            self.assertEqual(old.frames[0].integrity, "pass")
            self.assertNotEqual(old.frames[0].body_status, "unsupported", hex(msg_id))


if __name__ == "__main__":
    unittest.main()

