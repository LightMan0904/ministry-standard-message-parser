import unittest

from msgcheck.diagnostics import (
    GROUP_CONFLICT, GROUP_DUPLICATE, GROUP_INCOMPLETE, INVALID_SUBPACKAGE,
)
from msgcheck.engine import decode_sources
from msgcheck.inputs import load_raw_bytes, load_text_source
from tests.builders import frame808


def decode_wire(wire, **kw):
    return decode_sources([load_raw_bytes("source", wire)], **kw)


def frag(message_id=0xE001, body=b"abc", serial=100, total=3, index=1,
         phone="012345678901", version="2013"):
    return frame808(message_id, body, version=version, phone=phone, serial=serial,
                    total=total, index=index)


class ReassemblyTests(unittest.TestCase):
    def test_out_of_order_complete_and_payload_ordered(self):
        wire = frag(body=b"BBB", serial=101,index=2) + frag(body=b"AAA",serial=100,index=1) + frag(body=b"CCC",serial=102,index=3)
        r = decode_wire(wire, protocol="jt808")
        self.assertEqual(len(r.frames), 3)
        self.assertTrue(all(f.integrity == "pass" for f in r.frames))
        self.assertEqual(len(r.groups), 1)
        g = r.groups[0]
        self.assertEqual(g.status, "assembled")
        self.assertEqual(g.assembled_body, b"AAABBBCCC")
        self.assertEqual(g.received_indices, [1, 2, 3])
        self.assertEqual(g.missing_indices, [])
        self.assertEqual(g.expected_first_serial, 100)
        # Unknown vendor body is validly framed but semantically unsupported.
        self.assertEqual(g.body_status, "unsupported")
        self.assertEqual(r.exit_code, 3)

    def test_missing_fragment_never_assembles(self):
        wire = frag(body=b"AAA", serial=100,index=1) + frag(body=b"CCC",serial=102,index=3)
        g = decode_wire(wire, protocol="jt808").groups[0]
        self.assertEqual(g.status, "incomplete")
        self.assertEqual(g.missing_indices, [2])
        self.assertEqual(g.assembled_body, b"")
        self.assertEqual(g.fields, [])
        self.assertTrue(any(d.code == GROUP_INCOMPLETE for d in g.diagnostics))

    def test_duplicate_identical_counted_only_once(self):
        one=frag(body=b"AAA",serial=100,index=1); two=frag(body=b"BBB",serial=101,index=2); three=frag(body=b"CCC",serial=102,index=3)
        wire=two+one+two+three
        r=decode_wire(wire,protocol="jt808")
        g=r.groups[0]
        self.assertEqual(g.status,"assembled")
        self.assertEqual(g.assembled_body,b"AAABBBCCC")
        self.assertEqual(g.duplicate_count,1)
        self.assertTrue(any(d.code==GROUP_DUPLICATE for d in g.diagnostics))

    def test_conflicting_duplicate_never_assembles(self):
        good_one=frag(body=b"AAA",serial=100,index=1); bad_one=frag(body=b"XXX",serial=100,index=1)
        wire=good_one+bad_one+frag(body=b"BBB",serial=101,index=2)+frag(body=b"CCC",serial=102,index=3)
        g=decode_wire(wire,protocol="jt808").groups[0]
        self.assertEqual(g.status,"conflict")
        self.assertEqual(g.assembled_body,b"")
        self.assertTrue(any(d.code==GROUP_CONFLICT for d in g.diagnostics))

    def test_interleaved_groups_by_terminal_and_message(self):
        p1="012345678901"; p2="999999999999"
        wire=(frag(body=b"A1",serial=10,total=2,index=1,phone=p1,message_id=0xE001)+
              frag(body=b"B1",serial=20,total=2,index=1,phone=p1,message_id=0xE002)+
              frag(body=b"B2",serial=21,total=2,index=2,phone=p1,message_id=0xE002)+
              frag(body=b"A2",serial=11,total=2,index=2,phone=p1,message_id=0xE001)+
              frag(body=b"C1",serial=10,total=2,index=1,phone=p2,message_id=0xE001)+
              frag(body=b"C2",serial=11,total=2,index=2,phone=p2,message_id=0xE001))
        r=decode_wire(wire,protocol="jt808")
        self.assertEqual(len(r.groups),3)
        self.assertTrue(all(g.status=="assembled" for g in r.groups))
        self.assertEqual(sorted(g.assembled_body for g in r.groups),[b"A1A2",b"B1B2",b"C1C2"])

    def test_serial_wraparound(self):
        wire=frag(body=b"AA",serial=65535,total=2,index=1)+frag(body=b"BB",serial=0,total=2,index=2)
        g=decode_wire(wire,protocol="jt808").groups[0]
        self.assertEqual(g.status,"assembled")
        self.assertEqual(g.expected_first_serial,65535)
        self.assertEqual(g.assembled_body,b"AABB")

    def test_files_never_merged(self):
        a=load_text_source("a.txt",frag(body=b"AA",serial=10,total=2,index=1).hex())
        b=load_text_source("b.txt",frag(body=b"BB",serial=11,total=2,index=2).hex())
        r=decode_sources([a,b],protocol="jt808")
        self.assertEqual(len(r.groups),2)
        self.assertTrue(all(g.status=="incomplete" for g in r.groups))

    def test_invalid_index_and_total_are_header_errors(self):
        # Build with index > total; build with total zero needs manual override:
        bad=frag(total=2,index=3)
        r=decode_wire(bad,protocol="jt808")
        self.assertEqual(r.frames[0].integrity,"fail")
        self.assertTrue(r.frames[0].has_code(INVALID_SUBPACKAGE))
        self.assertEqual(r.groups,[])

    def test_declared_total_conflict(self):
        # Same implied first serial but different declared totals: group conflict.
        one=frag(body=b"AA",serial=50,total=2,index=1)
        two=frag(body=b"BB",serial=51,total=3,index=2)
        g=decode_wire(one+two,protocol="jt808").groups[0]
        self.assertEqual(g.status,"conflict")
        self.assertEqual(g.assembled_body,b"")

    def test_single_packet_flagged_is_reported_not_silently_dropped(self):
        one=frag(body=b"ONLY",serial=77,total=1,index=1)
        r=decode_wire(one,protocol="jt808")
        self.assertEqual(r.frames[0].integrity,"pass")
        self.assertTrue(r.frames[0].has_code("HEADER_SINGLE_PACKET_FLAGGED"))
        self.assertEqual(len(r.groups),1)
        self.assertEqual(r.groups[0].assembled_body,b"ONLY")


if __name__=="__main__":
    unittest.main()

