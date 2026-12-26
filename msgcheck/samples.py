"""Small, fully synthetic demonstration frames (no real device/business data)."""
from __future__ import annotations


def build_legacy_sample() -> bytes:
    """Build a self-consistent legacy command frame with an 80-byte payload."""
    payload_text = ("SYNTHETIC_DEMO_DATA_ONLY_" * 4)[:80].encode("ascii")
    seq = b"\x00\x00"
    device = b"T"                  # terminal side
    device_id = bytes.fromhex("5A5A0102")  # obvious test sentinel, not a real ID
    compression = b"\x00"
    model = b"\x00"
    command = bytes.fromhex("F205")        # raw opcode only; no alias in build
    body_without_soh = (b"\x10" + seq + device + device_id + compression +
                        model + command + len(payload_text).to_bytes(2, "big") +
                        payload_text)
    checksum = 0
    for b in body_without_soh:
        checksum ^= b
    return (b"\x7e\x01" + body_without_soh + bytes([checksum]) +
            b"\x04\x7e")


def sample_legacy_log() -> str:
    raw = build_legacy_sample()
    hx = raw.hex().upper()
    # Wrap as a neutral synthetic serial-style log with chunk numbers.
    chunks = [hx[i:i + 40] for i in range(0, len(hx), 40)]
    return "\n".join(
        f"DEMO 00:00:00 Text  {n:02d}:{chunk}"
        for n, chunk in enumerate(chunks, 1)
    )


def sample_808_log() -> str:
    """A synthetic JT/T 808-2013 heartbeat (old header, no company data)."""
    content = (bytes.fromhex("00020000") + bytes.fromhex("012345678901") +
               b"\x00\x01")
    cs = 0
    for b in content:
        cs ^= b
    return " ".join(f"{b:02X}" for b in (b"\x7e" + content + bytes([cs]) + b"\x7e"))

