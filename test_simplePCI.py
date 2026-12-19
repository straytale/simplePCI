"""Unit tests for simplePCI using fake config bytes and mocked sysfs access.

Run with: python3 -m unittest -v test_simplePCI
No real PCI hardware is touched: all sysfs reads/writes are mocked.
"""

import contextlib
import io
import json
import os
import random
import struct
import tempfile
import unittest
from unittest.mock import patch

import simplePCI as sp


class FakeTime:
    """Drop-in replacement for the ``time`` module used by simplePCI.

    ``sleep`` advances a virtual clock instead of really sleeping, and
    ``monotonic`` reads that clock. Patching ``sp.time`` with this object
    keeps the real stdlib ``time.sleep`` untouched (patching
    ``sp.time.sleep`` directly would patch the shared stdlib module
    process-wide) and makes poll-until-timeout loops terminate
    deterministically without busy-spinning for a real second.
    """

    def __init__(self):
        self.now = 0.0

    def sleep(self, seconds):
        self.now += seconds

    def monotonic(self):
        return self.now


def make_cfg(size=4096, header_type=0):
    """Build a minimal fake config space with a PCIe + MSI cap chain."""
    cfg = bytearray(size)
    struct.pack_into("<HH", cfg, 0x00, 0x8086, 0x1234)  # Vendor / Device
    struct.pack_into("<HH", cfg, 0x04, 0x0007, 0x0010)  # Command / Status (cap list)
    cfg[0x08:0x0C] = bytes([0x01, 0x02, 0x08, 0x01])  # Rev, ProgIF, Subclass, Class (NVMe)
    cfg[0x0E] = header_type
    cfg[0x34] = 0x50  # Capabilities pointer
    cfg[0x50] = 0x10  # PCI Express cap at 0x50
    cfg[0x51] = 0x70  # next -> 0x70
    cfg[0x70] = 0x05  # MSI cap at 0x70
    cfg[0x71] = 0x00  # end of list
    return bytes(cfg)


def make_rich_cfg():
    """Synthetic config space exercising every batch-3 decoder.

    PCIe cap at 0x50 (Root Port, slot implemented, version 2), then an
    Extended Capability chain: AER -> ACS -> SR-IOV -> Resizable BAR ->
    Secondary PCIe -> DPC -> L1 PM Substates.
    """
    cfg = bytearray(make_cfg())
    # Move the MSI cap past the full 0x3C-byte PCIe capability so the
    # Root/V2 registers at 0x50+0x20..0x38 do not overlap it.
    cfg[0x51] = 0x90
    cfg[0x70] = 0x00
    cfg[0x71] = 0x00
    cfg[0x90] = 0x05  # MSI cap at 0x90
    cfg[0x91] = 0x00  # end of list
    # --- PCIe Capability registers (cap base 0x50) ---
    struct.pack_into("<H", cfg, 0x50 + 0x02, 2 | (4 << 4) | (1 << 8) | (5 << 9))
    struct.pack_into("<I", cfg, 0x50 + 0x04, 2 | (1 << 5) | (3 << 6) | (2 << 9) | (1 << 15) | (1 << 28))
    struct.pack_into("<H", cfg, 0x50 + 0x08, 0x3 | (1 << 5) | (2 << 12))
    struct.pack_into("<H", cfg, 0x50 + 0x0A, (1 << 0) | (1 << 5))
    struct.pack_into("<I", cfg, 0x50 + 0x0C, 4 | (16 << 4) | (3 << 10) | (2 << 12) | (3 << 15) | (1 << 18) | (7 << 24))
    struct.pack_into("<H", cfg, 0x50 + 0x10, 2 | (1 << 6))
    struct.pack_into("<H", cfg, 0x50 + 0x12, 3 | (8 << 4) | (1 << 12) | (1 << 13))
    struct.pack_into("<I", cfg, 0x50 + 0x14, (1 << 0) | (1 << 1) | (1 << 6) | (25 << 7) | (1 << 15) | (3 << 19))
    struct.pack_into("<H", cfg, 0x50 + 0x18, (1 << 5) | (1 << 8))
    struct.pack_into("<H", cfg, 0x50 + 0x1A, (1 << 5) | (1 << 6))
    struct.pack_into("<H", cfg, 0x50 + 0x1C, (1 << 2) | (1 << 3))
    struct.pack_into("<H", cfg, 0x50 + 0x1E, 1)
    struct.pack_into("<I", cfg, 0x50 + 0x20, 0x0300 | (1 << 16))
    struct.pack_into("<I", cfg, 0x50 + 0x24, 3 | (1 << 4) | (1 << 5) | (1 << 11))
    struct.pack_into("<H", cfg, 0x50 + 0x28, 6 | (1 << 5) | (1 << 10))
    struct.pack_into("<I", cfg, 0x50 + 0x2C, (0b1111 << 1) | (1 << 8))
    struct.pack_into("<H", cfg, 0x50 + 0x30, 4 | (1 << 6))
    struct.pack_into("<H", cfg, 0x50 + 0x32, (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4))
    struct.pack_into("<I", cfg, 0x50 + 0x34, 1)

    def ext(off, cid, nxt, ver=1):
        struct.pack_into("<I", cfg, off, cid | (ver << 16) | (nxt << 20))

    # --- AER at 0x100 ---
    ext(0x100, 0x0001, 0x160, ver=2)
    struct.pack_into("<I", cfg, 0x100 + 0x04, (1 << 4) | (1 << 14))
    struct.pack_into("<I", cfg, 0x100 + 0x08, 1 << 12)
    struct.pack_into("<I", cfg, 0x100 + 0x0C, 1 << 14)
    struct.pack_into("<I", cfg, 0x100 + 0x10, (1 << 6) | (1 << 13))
    struct.pack_into("<I", cfg, 0x100 + 0x14, 1 << 0)
    struct.pack_into("<I", cfg, 0x100 + 0x18, 4 | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8))
    struct.pack_into("<I", cfg, 0x100 + 0x1C, 0xDEADBEEF)
    struct.pack_into("<I", cfg, 0x100 + 0x2C, 0x7)
    struct.pack_into("<I", cfg, 0x100 + 0x30, (1 << 0) | (1 << 2) | (1 << 4) | (3 << 27))
    struct.pack_into("<I", cfg, 0x100 + 0x34, 0x0300 | (0x0500 << 16))
    # --- ACS at 0x160 ---
    ext(0x160, 0x000D, 0x180)
    struct.pack_into("<H", cfg, 0x160 + 0x04, 0x7F)
    struct.pack_into("<H", cfg, 0x160 + 0x06, (1 << 0) | (1 << 2) | (1 << 4))
    struct.pack_into("<I", cfg, 0x160 + 0x08, 0x00000003)
    # --- SR-IOV at 0x180 ---
    ext(0x180, 0x0010, 0x1C0)
    struct.pack_into("<I", cfg, 0x180 + 0x04, (1 << 1) | (3 << 21))
    struct.pack_into("<H", cfg, 0x180 + 0x08, (1 << 0) | (1 << 3))
    struct.pack_into("<H", cfg, 0x180 + 0x0C, 8)
    struct.pack_into("<H", cfg, 0x180 + 0x0E, 64)
    struct.pack_into("<H", cfg, 0x180 + 0x10, 4)
    struct.pack_into("<H", cfg, 0x180 + 0x14, 256)
    struct.pack_into("<H", cfg, 0x180 + 0x16, 2)
    struct.pack_into("<H", cfg, 0x180 + 0x1A, 0x1235)
    struct.pack_into("<I", cfg, 0x180 + 0x1C, (1 << 0) | (1 << 9))
    struct.pack_into("<I", cfg, 0x180 + 0x20, 1 << 9)
    struct.pack_into("<I", cfg, 0x180 + 0x24, 0xFE00000C)
    # --- Resizable BAR at 0x1C0 (2 BARs) ---
    ext(0x1C0, 0x0015, 0x200)
    struct.pack_into("<I", cfg, 0x1C0 + 0x04, 0 | (1 << 3) | (((1 << 0) | (1 << 1) | (1 << 8)) << 12))
    struct.pack_into("<I", cfg, 0x1C0 + 0x08, 0 | (8 << 8))
    struct.pack_into("<I", cfg, 0x1C0 + 0x0C, 2 | (((1 << 0) | (1 << 2)) << 12))
    struct.pack_into("<I", cfg, 0x1C0 + 0x10, 2 | (2 << 8))
    # --- Secondary PCIe at 0x200 ---
    ext(0x200, 0x0019, 0x240)
    struct.pack_into("<I", cfg, 0x200 + 0x04, (1 << 0) | (1 << 1))
    struct.pack_into("<I", cfg, 0x200 + 0x08, (1 << 3) | (1 << 5))
    for lane in range(8):
        struct.pack_into("<H", cfg, 0x200 + 0x0C + lane * 2, lane | (1 << 4) | (2 << 8) | (3 << 12))
    # --- DPC at 0x240 ---
    ext(0x240, 0x001D, 0x280)
    struct.pack_into("<H", cfg, 0x240 + 0x04, 9 | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 11))
    struct.pack_into("<H", cfg, 0x240 + 0x06, (1 << 0) | (1 << 1) | (1 << 2))
    struct.pack_into("<H", cfg, 0x240 + 0x08, 1 | (1 << 3))
    struct.pack_into("<H", cfg, 0x240 + 0x0A, 0x0300)
    struct.pack_into("<I", cfg, 0x240 + 0x0C, 1 << 4)
    # --- L1 PM Substates at 0x280 ---
    ext(0x280, 0x001E, 0)
    struct.pack_into("<I", cfg, 0x280 + 0x04, 0x1F | (20 << 8) | (1 << 16) | (10 << 24))
    struct.pack_into("<I", cfg, 0x280 + 0x08, (1 << 2) | (1 << 3) | (5 << 4) | (20 << 8) | (1 << 16) | (10 << 24))
    struct.pack_into("<I", cfg, 0x280 + 0x0C, 1 | (10 << 3))
    return bytes(cfg)


def ext_fields(cfg, cap_id):
    """Return the decoded fields dict for one Extended Capability ID."""
    for entry in sp.decode_extended_capabilities(cfg):
        if entry["id"] == cap_id:
            return entry["fields"]
    raise AssertionError(f"extended capability 0x{cap_id:04X} not found")


class TestNormalizeBdf(unittest.TestCase):
    def test_short_form_gets_domain(self):
        self.assertEqual(sp.normalize_bdf("03:00.0"), "0000:03:00.0")

    def test_full_form_and_case(self):
        self.assertEqual(sp.normalize_bdf("0000:0A:1F.7"), "0000:0a:1f.7")

    def test_invalid_bdf_rejected(self):
        for bad in ("03:00", "03:00.8", "zz:00.0", ""):
            with self.assertRaises(ValueError):
                sp.normalize_bdf(bad)

    def test_slot_above_1f_rejected(self):
        # Device/slot number is 5 bits: 0x20 and above cannot exist.
        for bad in ("00:20.0", "00:ff.0", "0000:03:2a.1"):
            with self.assertRaises(ValueError):
                sp.normalize_bdf(bad)
        self.assertEqual(sp.normalize_bdf("00:1f.7"), "0000:00:1f.7")


class TestWalkCapabilities(unittest.TestCase):
    def test_basic_walk(self):
        caps = sp.walk_capabilities(make_cfg())
        self.assertEqual(caps, [(0x50, 0x10, 0x70), (0x70, 0x05, 0x00)])

    def test_pointer_low_bits_masked(self):
        cfg = bytearray(make_cfg())
        cfg[0x34] = 0x53  # reserved low bits set; must mask to 0x50
        caps = sp.walk_capabilities(bytes(cfg))
        self.assertEqual(caps[0][0], 0x50)

    def test_loop_terminates(self):
        cfg = bytearray(make_cfg())
        cfg[0x71] = 0x50  # MSI next points back to PCIe cap (loop)
        caps = sp.walk_capabilities(bytes(cfg))
        self.assertEqual(len(caps), 2)

    def test_no_cap_list_bit(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<H", cfg, 0x06, 0x0000)  # clear Capabilities List bit
        self.assertEqual(sp.walk_capabilities(bytes(cfg)), [])

    def test_truncated_cfg(self):
        self.assertEqual(sp.walk_capabilities(b"\x00" * 16), [])


class TestWalkExtendedCapabilities(unittest.TestCase):
    def test_extended_walk_and_tables(self):
        cfg = bytearray(make_cfg())
        # AER (0x0001) v1 at 0x100 -> Resizable BAR (0x0015) v1 at 0x140 -> end
        struct.pack_into("<I", cfg, 0x100, 0x0001 | (1 << 16) | (0x140 << 20))
        struct.pack_into("<I", cfg, 0x140, 0x0015 | (1 << 16))
        ext = sp.walk_extended_capabilities(bytes(cfg))
        self.assertEqual([(o, c) for o, c, _n, _v in ext], [(0x100, 0x0001), (0x140, 0x0015)])
        # Resizable BAR is an Extended Capability, not a standard one.
        self.assertEqual(sp.PCIE_EXT_CAP_NAMES[0x0015], "Resizable BAR")
        self.assertNotIn(0x1D, sp.PCI_CAP_NAMES)

    def test_no_extended_caps(self):
        self.assertEqual(sp.walk_extended_capabilities(make_cfg(size=256)), [])
        self.assertEqual(sp.walk_extended_capabilities(make_cfg()), [])

    def test_next_offset_low_bits_masked(self):
        cfg = bytearray(make_cfg())
        # Malformed next field 0x203: low two bits are implicitly
        # zero, so the walk must land on 0x200 and report 0x200.
        struct.pack_into("<I", cfg, 0x100, 0x0001 | (1 << 16) | (0x203 << 20))
        struct.pack_into("<I", cfg, 0x200, 0x0015 | (1 << 16))
        ext = sp.walk_extended_capabilities(bytes(cfg))
        self.assertEqual([(o, c, n) for o, c, n, _v in ext],
                         [(0x100, 0x0001, 0x200), (0x200, 0x0015, 0)])

    def test_self_referential_chain_terminates(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<I", cfg, 0x100, 0x0001 | (1 << 16) | (0x100 << 20))
        ext = sp.walk_extended_capabilities(bytes(cfg))
        self.assertEqual(len(ext), 1)


class TestValidateAccess(unittest.TestCase):
    def test_alignment_and_range(self):
        sp._validate_access(0x04, 4, 0x7)  # ok
        with self.assertRaises(ValueError):
            sp._validate_access(0x05, 4, 0x7)  # unaligned dword
        with self.assertRaises(ValueError):
            sp._validate_access(0x04, 2, 0x10000)  # value too wide
        with self.assertRaises(ValueError):
            sp._validate_access(0x1000, 4, 0x0)  # outside config space
        with self.assertRaises(ValueError):
            sp._validate_access(0x04, 3, 0x0)  # unsupported size


class TestFlr(unittest.TestCase):
    def test_flr_reads_devcap_bit28_and_rmw(self):
        cap_off = 0x50
        reads = {
            (cap_off + 0x04, 4): 1 << 28,  # Device Capabilities: FLR supported
            (cap_off + 0x28, 2): 0x1234,  # Device Control 2 existing bits
            (0x00, 2): 0x8086,  # Vendor ID (device ready after FLR)
        }

        def fake_read(_bdf, offset, size=4):
            return reads[(offset, size)]

        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=fake_read
        ) as mock_read, patch.object(sp, "write_field", return_value=0x9234) as mock_write, patch.object(
            sp, "time", FakeTime()
        ):
            self.assertTrue(sp.flr("03:00.0", yes=True))

        # Support check must read Device Capabilities (cap+0x04), not cap+0x24.
        read_offsets = [call.args[1] for call in mock_read.call_args_list]
        self.assertIn(cap_off + 0x04, read_offsets)
        self.assertNotIn(cap_off + 0x24, read_offsets)
        # Write must be read-modify-write: 0x1234 | (1 << 15), other bits preserved.
        mock_write.assert_called_once_with("0000:03:00.0", cap_off + 0x28, 0x9234, 2)

    def test_flr_unsupported_when_bit28_clear(self):
        cap_off = 0x50
        # Bit 3 set (the old, wrong check) but bit 28 clear: must be unsupported.
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", return_value=(1 << 3)
        ), patch.object(sp, "write_field") as mock_write:
            self.assertFalse(sp.flr("03:00.0", yes=True))
        mock_write.assert_not_called()

    def test_flr_timeout_when_device_never_ready(self):
        cap_off = 0x50

        def fake_read(_bdf, offset, size=4):
            if offset == cap_off + 0x04:
                return 1 << 28  # FLR supported
            if offset == cap_off + 0x28:
                return 0x0000  # Device Control 2
            return 0xFFFF  # Vendor ID never valid: device not ready

        fake_time = FakeTime()
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=fake_read
        ), patch.object(sp, "write_field", return_value=0x8000), patch.object(sp, "time", fake_time):
            self.assertFalse(sp.flr("03:00.0", yes=True))
        # Virtual clock must have advanced past the 100 ms wait + 1 s poll.
        self.assertGreaterEqual(fake_time.now, 1.1)


class TestHotReset(unittest.TestCase):
    def test_deassert_rereads_bridge_control(self):
        # header type=1, Bridge Control first read 0x0000,
        # re-read before de-assert 0x0041 (bit 0 changed meanwhile).
        with patch.object(sp, "read_field", side_effect=[1, 0x0000, 0x0041]), patch.object(
            sp, "write_field", return_value=0
        ) as mock_write, patch.object(sp, "time", FakeTime()):
            self.assertTrue(sp.hot_reset("00:01.0", yes=True))
        writes = [call.args[2] for call in mock_write.call_args_list]
        # Assert writes 0x0040; de-assert must preserve the fresh bit 0 -> 0x0001,
        # not the stale 0x0000.
        self.assertEqual(writes, [0x0040, 0x0001])

    def test_endpoint_rejected(self):
        with patch.object(sp, "read_field", return_value=0), patch.object(sp, "write_field") as mock_write:
            self.assertFalse(sp.hot_reset("03:00.0", yes=True))
        mock_write.assert_not_called()


class TestLinkDisable(unittest.TestCase):
    def test_endpoint_port_type_rejected(self):
        cap_off = 0x50
        # PCIe Capabilities Register: port type 0 (Endpoint).
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", return_value=0x0000
        ), patch.object(sp, "write_field") as mock_write:
            self.assertFalse(sp.link_disable("03:00.0", yes=True, mounts_path="/dev/null"))
        mock_write.assert_not_called()

    def test_root_port_disables_and_polls(self):
        cap_off = 0x50
        # Reads in order: cap reg (Root Port), Link Control, Link Status (down), Link Control.
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=[0x0040, 0x0000, 0x0000, 0x0010]
        ), patch.object(sp, "write_field", return_value=0x0010) as mock_write, patch.object(
            sp, "time", FakeTime()
        ):
            self.assertTrue(sp.link_disable("00:01.0", yes=True, mounts_path="/dev/null"))
        mock_write.assert_called_once_with("0000:00:01.0", cap_off + 0x10, 0x0010, 2)

    def test_link_still_active_after_timeout(self):
        cap_off = 0x50

        def fake_read(_bdf, offset, size=2):
            if offset == cap_off + 0x02:
                return 0x0040  # Root Port
            if offset == cap_off + 0x12:
                return 1 << 13  # DLL Active never clears
            return 0x0010  # Link Control: disable bit stuck

        fake_time = FakeTime()
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=fake_read
        ), patch.object(sp, "write_field", return_value=0x0010), patch.object(sp, "time", fake_time):
            self.assertFalse(sp.link_disable("00:01.0", yes=True, mounts_path="/dev/null"))
        self.assertGreaterEqual(fake_time.now, 1.0)

    def test_link_status_all_ones_means_down(self):
        cap_off = 0x50
        # Link Status reads back 0xFFFF (fabric no-response after
        # the link drops): that is link-down, not DLL-active.
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=[0x0040, 0x0000, 0xFFFF, 0x0010]
        ), patch.object(sp, "write_field", return_value=0x0010), patch.object(
            sp, "time", FakeTime()
        ):
            self.assertTrue(sp.link_disable("00:01.0", yes=True,
                                              mounts_path="/dev/null"))

    def test_disable_bit_ignored(self):
        cap_off = 0x50
        # Link Control reads back without bit 4: hardware ignored the write.
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=[0x0040, 0x0000, 0x0000, 0x0000]
        ), patch.object(sp, "write_field", return_value=0x0000), patch.object(sp, "time", FakeTime()):
            self.assertFalse(sp.link_disable("00:01.0", yes=True, mounts_path="/dev/null"))


class TestDoWrite(unittest.TestCase):
    def test_write_shows_target_and_writes(self):
        out = io.StringIO()
        with patch.object(sp, "read_field", return_value=0x0000), patch.object(
            sp, "write_field", return_value=0x0007
        ) as mock_write, contextlib.redirect_stdout(out):
            self.assertTrue(sp.do_write("03:00.0", "0x04", "0x0007", 4, yes=True))
        text = out.getvalue()
        self.assertIn("About to write 0x00000007", text)
        self.assertIn("config offset 0x04", text)
        mock_write.assert_called_once_with("0000:03:00.0", 0x04, 0x0007, 4)

    def test_write_rejects_bad_input(self):
        with patch.object(sp, "write_field") as mock_write:
            self.assertFalse(sp.do_write("03:00.0", "xyz", "1", 4, yes=True))
            self.assertFalse(sp.do_write("03:00.0", "0x05", "1", 4, yes=True))  # unaligned
            self.assertFalse(sp.do_write("03:00.0", "0x04", "0x10000", 2, yes=True))  # too wide
            self.assertFalse(sp.do_write("03:00.0", "0x04", "-1", 4, yes=True))  # negative
        mock_write.assert_not_called()

    def test_write_accepts_leading_zero_decimal(self):
        # "010" is plain decimal 10, not an invalid octal-style literal.
        with patch.object(sp, "read_field", return_value=0x0000), patch.object(
            sp, "write_field", return_value=10
        ) as mock_write, contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(sp.do_write("03:00.0", "04", "010", 4, yes=True))
        mock_write.assert_called_once_with("0000:03:00.0", 0x04, 10, 4)


class TestPrintHeader(unittest.TestCase):
    def test_type0_offsets_and_padding(self):
        cfg = bytearray(make_cfg(header_type=0))
        struct.pack_into("<H", cfg, 0x02, 0x0007)  # Device ID needing zero padding
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sp.print_header(bytes(cfg))
        text = out.getvalue()
        self.assertIn("BAR5", text)
        self.assertIn("0x02", text)  # Device ID offset
        self.assertIn("0x0007", text)  # zero-padded value
        self.assertIn("NVMe", text)  # class decode for 0x010802

    def test_type1_shows_bridge_fields(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sp.print_header(make_cfg(header_type=1))
        text = out.getvalue()
        self.assertIn("Bridge Control", text)
        self.assertNotIn("BAR5", text)


class TestMain(unittest.TestCase):
    def run_main(self, argv):
        with patch.object(sp.sys, "argv", ["simplePCI.py"] + argv), contextlib.redirect_stdout(
            io.StringIO()
        ), contextlib.redirect_stderr(io.StringIO()):
            return sp.main()

    def test_invalid_bdf_exits_2(self):
        with self.assertRaises(SystemExit) as ctx:
            self.run_main(["-s", "zz:00.0"])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_device_exits_1(self):
        with patch.object(sp, "read_config", side_effect=FileNotFoundError("not found")):
            self.assertEqual(self.run_main(["-s", "03:00.0"]), 1)

    def test_dump_success_exits_0(self):
        with patch.object(sp, "read_config", return_value=make_cfg()):
            self.assertEqual(self.run_main(["-s", "03:00.0"]), 0)

    def test_failed_action_exits_1(self):
        with patch.object(sp, "flr", return_value=False):
            self.assertEqual(self.run_main(["-s", "03:00.0", "--flr", "--yes"]), 1)


class TestDecodePcieCap(unittest.TestCase):
    def setUp(self):
        caps = sp.decode_capabilities(make_rich_cfg())
        self.pcie = next(c for c in caps if c["id"] == 0x10)["fields"]

    def test_capabilities_register(self):
        cap = self.pcie["pcie_capabilities"]
        self.assertEqual(cap["capability_version"], 2)
        self.assertEqual(cap["device_port_type"], 4)
        self.assertEqual(cap["device_port_type_name"], "Root Port")
        self.assertTrue(cap["slot_implemented"])
        self.assertEqual(cap["interrupt_message_number"], 5)

    def test_device_capabilities_and_status(self):
        devcap = self.pcie["device_capabilities"]
        self.assertEqual(devcap["max_payload_size_supported"], 2)
        self.assertEqual(devcap["max_payload_size_supported_bytes"], 512)
        self.assertTrue(devcap["function_level_reset_capability"])
        devstatus = self.pcie["device_status"]
        self.assertTrue(devstatus["correctable_error_detected"])
        self.assertTrue(devstatus["transactions_pending"])
        self.assertFalse(devstatus["fatal_error_detected"])

    def test_link_capabilities_and_status(self):
        linkcap = self.pcie["link_capabilities"]
        self.assertEqual(linkcap["max_link_speed"], 4)
        self.assertIn("Gen4", linkcap["max_link_speed_name"])
        self.assertEqual(linkcap["maximum_link_width"], 16)
        self.assertEqual(linkcap["aspm_support"], 3)
        self.assertEqual(linkcap["port_number"], 7)
        linkstatus = self.pcie["link_status"]
        self.assertEqual(linkstatus["current_link_speed"], 3)
        self.assertIn("Gen3", linkstatus["current_link_speed_name"])
        self.assertEqual(linkstatus["negotiated_link_width"], 8)
        self.assertFalse(linkstatus["link_training"])
        self.assertTrue(linkstatus["data_link_layer_link_active"])

    def test_slot_and_root_registers(self):
        slotcap = self.pcie["slot_capabilities"]
        self.assertTrue(slotcap["hot_plug_capable"])
        self.assertEqual(slotcap["physical_slot_number"], 3)
        self.assertEqual(slotcap["slot_power_limit_value"], 25)
        slotstatus = self.pcie["slot_status"]
        self.assertTrue(slotstatus["presence_detect_state"])
        self.assertTrue(slotstatus["mrl_sensor_state"])
        rootstatus = self.pcie["root_status"]
        self.assertEqual(rootstatus["pme_requester_id"], 0x0300)
        self.assertTrue(rootstatus["pme_status"])

    def test_version2_registers(self):
        self.assertTrue(self.pcie["device_capabilities_2"]["ltr_mechanism_supported"])
        self.assertTrue(self.pcie["device_capabilities_2"]["ari_forwarding_supported"])
        devctl2 = self.pcie["device_control_2"]
        self.assertEqual(devctl2["completion_timeout_value"], 6)
        self.assertFalse(devctl2["initiate_flr"])
        self.assertEqual(
            self.pcie["link_capabilities_2"]["supported_link_speeds"],
            ["2.5 GT/s (Gen1)", "5.0 GT/s (Gen2)", "8.0 GT/s (Gen3)", "16.0 GT/s (Gen4)"],
        )
        self.assertEqual(self.pcie["link_control_2"]["target_link_speed"], 4)
        self.assertTrue(self.pcie["link_status_2"]["equalization_8gts_complete"])

    def test_endpoint_v1_has_no_slot_root_or_v2(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<H", cfg, 0x50 + 0x02, 1)  # version 1, Endpoint, no slot
        caps = sp.decode_capabilities(bytes(cfg))
        fields = next(c for c in caps if c["id"] == 0x10)["fields"]
        self.assertNotIn("slot_capabilities", fields)
        self.assertNotIn("root_control", fields)
        self.assertNotIn("device_capabilities_2", fields)
        self.assertIn("link_status", fields)


class TestDevCap2DevCtl2Regression(unittest.TestCase):
    """Regression tests for the QEMU-found DevCap2/DevCtl2 field-table
    misalignment (fields from LN System CLS on were shifted by +2)."""

    def pcie_fields(self, devcap2=None, devctl2=None):
        cfg = bytearray(make_rich_cfg())
        if devcap2 is not None:
            struct.pack_into("<I", cfg, 0x50 + 0x24, devcap2)
        if devctl2 is not None:
            struct.pack_into("<H", cfg, 0x50 + 0x28, devctl2)
        caps = sp.decode_capabilities(bytes(cfg))
        return next(c for c in caps if c["id"] == 0x10)["fields"], bytes(cfg)

    def test_qemu_devcap2_0x00300000(self):
        # QEMU NVMe raw DevCap2: bits 20,21 set (ExtFmt+, EETLPPrefix+).
        fields, cfg = self.pcie_fields(devcap2=0x00300000)
        devcap2 = fields["device_capabilities_2"]
        self.assertIs(devcap2["extended_fmt_field_supported"], True)
        self.assertIs(devcap2["end_end_tlp_prefix_supported"], True)
        self.assertEqual(devcap2["max_end_end_tlp_prefixes"], 4)  # encoding 0 -> 4
        self.assertIs(devcap2["ten_bit_tag_completer_supported"], False)
        self.assertIs(devcap2["ten_bit_tag_requester_supported"], False)
        self.assertEqual(devcap2["obff_supported"], 0)
        self.assertEqual(devcap2["ln_system_cls"], 0)
        self.assertIs(devcap2["frs_supported"], False)
        self.assertEqual(devcap2["emergency_power_reduction_supported"], 0)
        self.assertIs(devcap2["emergency_power_reduction_init_required"], False)
        # Text output must not repeat the old false report (requester: 3).
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sp.print_capabilities(sp.decode_capabilities(cfg))
        text = out.getvalue()
        self.assertIn("Extended Fmt field supported: yes", text)
        self.assertIn("End end TLP prefix supported: yes", text)
        self.assertIn("Max end end TLP prefixes: 4", text)
        self.assertIn("Ten bit tag completer supported: no", text)
        self.assertIn("Ten bit tag requester supported: no", text)
        self.assertNotIn("Ten bit tag requester supported: 3", text)
        self.assertNotIn("Ten bit tag requester supported: yes", text)
        self.assertIn("OBFF supported: 0", text)
        self.assertIn("FRS supported: no", text)

    def test_ten_bit_tag_frs_ln_cls_and_obff_positions(self):
        value = (2 << 14) | (1 << 16) | (1 << 17) | (3 << 18) | (1 << 27)
        fields, _cfg = self.pcie_fields(devcap2=value)
        devcap2 = fields["device_capabilities_2"]
        self.assertEqual(devcap2["ln_system_cls"], 2)  # bits 15:14
        self.assertIs(devcap2["ten_bit_tag_completer_supported"], True)  # bit 16
        self.assertIs(devcap2["ten_bit_tag_requester_supported"], True)  # bit 17
        self.assertEqual(devcap2["obff_supported"], 3)  # bits 19:18
        self.assertIs(devcap2["extended_fmt_field_supported"], False)
        self.assertIs(devcap2["frs_supported"], True)  # bit 27

    def test_max_end_end_tlp_prefixes_encoding(self):
        for encoding, expected in ((0, 4), (1, 1), (2, 2), (3, 3)):
            with self.subTest(encoding=encoding):
                fields, _cfg = self.pcie_fields(devcap2=(1 << 21) | (encoding << 22))
                self.assertEqual(
                    fields["device_capabilities_2"]["max_end_end_tlp_prefixes"], expected
                )

    def test_emergency_power_reduction_positions(self):
        fields, _cfg = self.pcie_fields(devcap2=(2 << 24) | (1 << 26))
        devcap2 = fields["device_capabilities_2"]
        self.assertEqual(devcap2["emergency_power_reduction_supported"], 2)  # bits 25:24
        self.assertIs(devcap2["emergency_power_reduction_init_required"], True)  # bit 26
        # The old (wrong) positions, bits 28/29, must decode as nothing.
        fields, _cfg = self.pcie_fields(devcap2=(1 << 28) | (1 << 29))
        devcap2 = fields["device_capabilities_2"]
        self.assertEqual(devcap2["emergency_power_reduction_supported"], 0)
        self.assertIs(devcap2["emergency_power_reduction_init_required"], False)

    def test_devctl2_epr_blocking_obff_positions(self):
        fields, _cfg = self.pcie_fields(devctl2=(1 << 11) | (1 << 12) | (3 << 13))
        devctl2 = fields["device_control_2"]
        self.assertIs(devctl2["emergency_power_reduction_request"], True)  # bit 11
        self.assertIs(devctl2["end_end_tlp_prefix_blocking"], True)  # bit 12
        self.assertEqual(devctl2["obff_enable"], 3)  # bits 14:13
        self.assertEqual(devctl2["obff_enable_name"], "WAKE#")
        self.assertIs(devctl2["initiate_flr"], False)  # bit 15 unchanged
        # Bits 11:13 all set were the old 3-bit OBFF field (value 7);
        # correctly they are EPR Request + Blocking + OBFF Enable 1.
        fields, _cfg = self.pcie_fields(devctl2=7 << 11)
        devctl2 = fields["device_control_2"]
        self.assertEqual(devctl2["obff_enable"], 1)
        self.assertEqual(devctl2["obff_enable_name"], "Message A")
        self.assertIs(devctl2["end_end_tlp_prefix_blocking"], True)


class TestBar64Pairing(unittest.TestCase):
    """Regression tests for 64-bit BAR pairing (QEMU BAR0/BAR1)."""

    def cfg_with_bars(self, bar_values, header_type=0):
        cfg = bytearray(make_cfg(header_type=header_type))
        for i, value in enumerate(bar_values):
            struct.pack_into("<I", cfg, 0x10 + i * 4, value)
        return bytes(cfg)

    def test_mem64_bar0_bar1_merged(self):
        cfg = self.cfg_with_bars([0xFEBB0004, 0x00000002])
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual(len(bars), 5)  # 6 slots, BAR0+BAR1 merged into one
        self.assertEqual([b["index"] for b in bars], [0, 2, 3, 4, 5])
        bar0 = bars[0]
        self.assertEqual(bar0["kind"], "Mem64")
        self.assertEqual(bar0["value"], 0x2_FEBB0000)
        self.assertEqual(bar0["address"], 0x2_FEBB0000)
        self.assertEqual(bar0["value_hex"], "0x00000002FEBB0000")
        self.assertEqual(bar0["raw_low"], 0xFEBB0004)
        self.assertEqual(bar0["raw_high"], 0x00000002)
        self.assertIs(bar0["prefetchable"], False)
        # JSON view: one entry for the pair, merged address.
        parsed = json.loads(json.dumps(sp.decode_config(cfg, "03:00.0")))
        self.assertEqual(len(parsed["header"]["bars"]), 5)
        self.assertEqual(parsed["header"]["bars"][0]["value"], 0x2_FEBB0000)
        # Text view: single merged line, no independent BAR1 line.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sp.print_header(cfg)
        text = out.getvalue()
        self.assertIn("BAR0-1 (Mem64)", text)
        self.assertIn("0x00000002FEBB0000", text)
        self.assertNotIn("BAR1 (Mem32)", text)

    def test_mem64_bar0_with_zero_high_dword(self):
        cfg = self.cfg_with_bars([0xFEBB0004, 0x00000000])
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual(len(bars), 5)
        self.assertEqual(bars[0]["value"], 0xFEBB0000)
        self.assertEqual(bars[0]["raw_high"], 0)

    def test_mem64_prefetchable_preserved(self):
        cfg = self.cfg_with_bars([0xFEBB000C, 0x00000001])
        bar0 = sp.decode_header(cfg)["bars"][0]
        self.assertEqual(bar0["kind"], "Mem64 Prefetch")
        self.assertIs(bar0["prefetchable"], True)
        self.assertEqual(bar0["value"], 0x1_FEBB0000)

    def test_type1_mem64_pair(self):
        cfg = self.cfg_with_bars([0xFEBB0004, 0x00000002], header_type=1)
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual(len(bars), 1)  # Type 1 has only BAR0/BAR1
        self.assertEqual(bars[0]["value"], 0x2_FEBB0000)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sp.print_header(cfg)
        self.assertIn("BAR0-1 (Mem64)", out.getvalue())

    def test_io_and_mem32_unchanged(self):
        cfg = self.cfg_with_bars([0x0000C001, 0xFE000000, 0xFE100008])
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual(len(bars), 6)
        self.assertEqual(bars[0]["kind"], "IO")
        self.assertEqual(bars[0]["value"], 0x0000C001)
        self.assertEqual(bars[0]["address"], 0x0000C000)
        self.assertEqual(bars[1]["kind"], "Mem32")
        self.assertEqual(bars[1]["value"], 0xFE000000)
        self.assertEqual(bars[2]["kind"], "Mem32 Prefetch")
        self.assertIs(bars[2]["prefetchable"], True)

    def test_two_mem64_pairs_and_odd_index_pair(self):
        cfg = self.cfg_with_bars([0xFEBB0004, 1, 0xFE000004, 2, 0, 0])
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual([b["index"] for b in bars], [0, 2, 4, 5])
        self.assertEqual(bars[1]["value"], 0x2_FE000000)
        # A Mem64 type at an odd index still merges with its successor.
        cfg = self.cfg_with_bars([0xFE000000, 0xFE100004, 3, 0, 0, 0])
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual([b["index"] for b in bars], [0, 1, 3, 4, 5])
        self.assertEqual(bars[1]["value"], 0x3_FE100000)

    def test_mem64_in_last_slot_does_not_crash(self):
        cfg = self.cfg_with_bars([0, 0, 0, 0, 0, 0xFE000004])
        bars = sp.decode_header(cfg)["bars"]
        self.assertEqual(len(bars), 6)  # no BAR6 to merge with
        self.assertEqual(bars[5]["index"], 5)
        self.assertEqual(bars[5]["kind"], "Mem64")
        self.assertEqual(bars[5]["value"], 0xFE000000)
        self.assertIsNone(bars[5]["raw_high"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sp.print_header(cfg)  # must not raise
        self.assertIn("BAR5 (Mem64)", out.getvalue())


class TestDecodeAer(unittest.TestCase):
    def setUp(self):
        self.fields = ext_fields(make_rich_cfg(), 0x0001)

    def test_error_status_names(self):
        uncor = self.fields["uncorrectable_error_status"]
        self.assertEqual(
            uncor["errors"], ["Data Link Protocol Error", "Completion Timeout"]
        )
        cor = self.fields["correctable_error_status"]
        self.assertEqual(cor["errors"], ["Bad TLP", "Advisory Non-Fatal Error"])

    def test_mask_and_severity(self):
        self.assertEqual(
            self.fields["uncorrectable_error_mask"]["masked_errors"],
            ["Poisoned TLP Received"],
        )
        self.assertEqual(
            self.fields["uncorrectable_error_severity"]["fatal_errors"],
            ["Completion Timeout"],
        )

    def test_capabilities_control_and_source_id(self):
        adv = self.fields["advanced_error_capabilities_and_control"]
        self.assertEqual(adv["first_error_pointer"], 4)
        self.assertTrue(adv["ecrc_generation_capable"])
        self.assertTrue(adv["ecrc_check_enable"])
        src = self.fields["error_source_identification"]
        self.assertEqual(src["correctable_error_source_id"], 0x0300)
        self.assertEqual(src["fatal_nonfatal_error_source_id"], 0x0500)
        self.assertEqual(self.fields["header_log"][0], "0xDEADBEEF")
        root = self.fields["root_error_status"]
        self.assertIn("ERR_COR Received", root["flags"])
        self.assertEqual(root["advanced_error_interrupt_message_number"], 3)


class TestDecodeAcs(unittest.TestCase):
    def test_capability_and_control(self):
        fields = ext_fields(make_rich_cfg(), 0x000D)
        self.assertTrue(fields["acs_capability"]["source_validation_supported"])
        self.assertTrue(fields["acs_capability"]["direct_translated_p2p_supported"])
        ctl = fields["acs_control"]
        self.assertTrue(ctl["source_validation_enable"])
        self.assertTrue(ctl["upstream_forwarding_enable"])
        self.assertFalse(ctl["translation_blocking_enable"])
        self.assertEqual(fields["acs_egress_control_vector"][0], "0x00000003")


class TestDecodeSriov(unittest.TestCase):
    def test_vf_fields(self):
        fields = ext_fields(make_rich_cfg(), 0x0010)
        self.assertEqual(fields["initial_vfs"], 8)
        self.assertEqual(fields["total_vfs"], 64)
        self.assertEqual(fields["num_vfs"], 4)
        self.assertEqual(fields["first_vf_offset"], 256)
        self.assertEqual(fields["vf_stride"], 2)
        self.assertEqual(fields["vf_device_id"], 0x1235)
        self.assertTrue(fields["sriov_control"]["vf_enable"])
        self.assertTrue(fields["sriov_control"]["vf_memory_space_enable"])
        self.assertFalse(fields["sriov_control"]["vf_migration_enable"])

    def test_page_sizes(self):
        fields = ext_fields(make_rich_cfg(), 0x0010)
        self.assertEqual(fields["supported_page_sizes"]["page_sizes"], ["4 KiB", "2 MiB"])
        self.assertEqual(fields["supported_page_sizes"]["page_sizes_bytes"], [4096, 2097152])
        self.assertEqual(fields["system_page_size"]["page_size"], "2 MiB")
        self.assertEqual(fields["vf_bars"][0]["kind"], "Mem64 Prefetch")


class TestDecodeResizableBar(unittest.TestCase):
    def test_two_bars(self):
        fields = ext_fields(make_rich_cfg(), 0x0015)
        self.assertEqual(fields["number_of_resizable_bars"], 2)
        bar0, bar1 = fields["bars"]
        self.assertEqual(bar0["bar_index"], 0)
        self.assertEqual(bar0["supported_sizes"], ["1 MiB", "2 MiB", "256 MiB"])
        self.assertEqual(bar0["current_size"], "256 MiB")
        self.assertEqual(bar0["current_size_bytes"], 256 << 20)
        self.assertEqual(bar1["bar_index"], 2)
        self.assertEqual(bar1["supported_sizes"], ["1 MiB", "4 MiB"])
        self.assertEqual(bar1["current_size"], "4 MiB")


class TestDecodeSecondaryPcie(unittest.TestCase):
    def test_link_control_3_and_lane_errors(self):
        fields = ext_fields(make_rich_cfg(), 0x0019)
        lc3 = fields["link_control_3"]
        self.assertTrue(lc3["perform_equalization"])
        self.assertTrue(lc3["link_equalization_request_interrupt_enable"])
        self.assertEqual(fields["lane_error_status"]["lanes_with_errors"], [3, 5])

    def test_equalization_control_bounded_by_link_width(self):
        fields = ext_fields(make_rich_cfg(), 0x0019)
        lanes = fields["equalization_control"]
        self.assertEqual(len(lanes), 8)  # negotiated width x8
        self.assertEqual(lanes[3]["downstream_port_transmitter_preset"], 3)
        self.assertEqual(lanes[3]["downstream_port_receiver_preset_hint"], 1)
        self.assertEqual(lanes[3]["upstream_port_transmitter_preset"], 2)
        self.assertEqual(lanes[3]["upstream_port_receiver_preset_hint"], 3)


class TestDecodeDpc(unittest.TestCase):
    def test_capability_control_status(self):
        fields = ext_fields(make_rich_cfg(), 0x001D)
        cap = fields["dpc_capability"]
        self.assertEqual(cap["interrupt_message_number"], 9)
        self.assertEqual(cap["rp_pio_log_size_dw"], 4)
        self.assertTrue(cap["software_triggering_supported"])
        ctl = fields["dpc_control"]
        self.assertTrue(ctl["dpc_trigger_enable_nonfatal"])
        self.assertTrue(ctl["dpc_trigger_enable_fatal"])
        status = fields["dpc_status"]
        self.assertEqual(status["trigger_reason_name"], "Uncorrectable Fatal Error")
        self.assertTrue(status["dpc_trigger_status"])
        self.assertEqual(fields["dpc_error_source_id"], 0x0300)
        self.assertEqual(fields["rp_pio_status"]["value"], 1 << 4)

    def test_ext_cap_name_is_dpc_not_dvsec(self):
        self.assertIn("Downstream Port Containment", sp.PCIE_EXT_CAP_NAMES[0x001D])
        self.assertIn("DVSEC", sp.PCIE_EXT_CAP_NAMES[0x0023])


class TestDecodeL1ss(unittest.TestCase):
    def test_capabilities_and_controls(self):
        fields = ext_fields(make_rich_cfg(), 0x001E)
        cap = fields["l1_pm_substates_capabilities"]
        self.assertTrue(cap["aspm_l12_supported"])
        self.assertTrue(cap["pci_pm_l11_supported"])
        self.assertEqual(cap["port_common_mode_restore_time_us"], 20)
        self.assertEqual(cap["port_t_power_on_value"], 10)
        self.assertEqual(cap["port_t_power_on_scale"], 1)
        self.assertEqual(cap["port_t_power_on_us"], 20)
        ctl1 = fields["l1_pm_substates_control_1"]
        self.assertTrue(ctl1["aspm_l12_enable"])
        self.assertTrue(ctl1["aspm_l11_enable"])
        self.assertFalse(ctl1["pci_pm_l12_enable"])
        self.assertEqual(ctl1["l12_threshold_value"], 5)
        ctl2 = fields["l1_pm_substates_control_2"]
        self.assertEqual(ctl2["t_power_on_value"], 10)
        self.assertEqual(ctl2["t_power_on_scale"], 1)
        self.assertEqual(ctl2["t_power_on_us"], 20)


class TestDecodeConfigJson(unittest.TestCase):
    def test_decode_config_schema(self):
        decoded = sp.decode_config(make_rich_cfg(), "03:00.0")
        self.assertEqual(decoded["device"]["bdf"], "0000:03:00.0")
        self.assertEqual(decoded["device"]["vendor_id"], 0x8086)
        self.assertEqual(decoded["device"]["class_code"], "0x010802")
        self.assertEqual(decoded["header"]["bars"][0]["index"], 0)
        pcie = next(c for c in decoded["capabilities"] if c["id"] == 0x10)
        self.assertEqual(pcie["offset"], 0x50)
        self.assertEqual(pcie["fields"]["link_status"]["negotiated_link_width"], 8)
        ext_ids = [c["id"] for c in decoded["extended_capabilities"]]
        self.assertEqual(ext_ids, [0x0001, 0x000D, 0x0010, 0x0015, 0x0019, 0x001D, 0x001E])

    def test_json_round_trip(self):
        text = json.dumps(sp.decode_config(make_rich_cfg(), "03:00.0"))
        parsed = json.loads(text)
        aer = next(c for c in parsed["extended_capabilities"] if c["id"] == 0x0001)
        self.assertEqual(
            aer["fields"]["error_source_identification"]["correctable_error_source_id"],
            0x0300,
        )
        rebar = next(c for c in parsed["extended_capabilities"] if c["id"] == 0x0015)
        self.assertEqual(rebar["fields"]["bars"][0]["current_size"], "256 MiB")

    def test_truncated_extended_cap_does_not_crash(self):
        cfg = bytearray(make_cfg())
        # AER header claims a next cap far beyond the buffer; cfg ends at 0x110.
        struct.pack_into("<I", cfg, 0x100, 0x0001 | (1 << 16) | (0x800 << 20))
        struct.pack_into("<I", cfg, 0x104, 1 << 4)
        decoded = sp.decode_config(bytes(cfg[:0x110]))
        aer = decoded["extended_capabilities"][0]
        self.assertEqual(
            aer["fields"]["uncorrectable_error_status"]["errors"],
            ["Data Link Protocol Error"],
        )
        self.assertNotIn("error_source_identification", aer["fields"])


class TestJsonCli(unittest.TestCase):
    def run_main_capture(self, argv):
        out = io.StringIO()
        with patch.object(sp.sys, "argv", ["simplePCI.py"] + argv), contextlib.redirect_stdout(
            out
        ), contextlib.redirect_stderr(io.StringIO()):
            code = sp.main()
        return code, out.getvalue()

    def test_json_output_parses(self):
        with patch.object(sp, "read_config", return_value=make_rich_cfg()):
            code, text = self.run_main_capture(["-s", "03:00.0", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(text)
        self.assertEqual(parsed["device"]["vendor_id"], 0x8086)
        self.assertEqual(parsed["device"]["bdf"], "0000:03:00.0")
        sriov = next(c for c in parsed["extended_capabilities"] if c["id"] == 0x0010)
        self.assertEqual(sriov["fields"]["total_vfs"], 64)

    def test_json_with_verbose_still_json(self):
        with patch.object(sp, "read_config", return_value=make_rich_cfg()):
            code, text = self.run_main_capture(["-s", "03:00.0", "-v", "--json"])
        self.assertEqual(code, 0)
        json.loads(text)  # must not raise

    def test_json_rejected_with_write_and_reset(self):
        for argv in (
            ["-s", "03:00.0", "--json", "--flr"],
            ["-s", "03:00.0", "--json", "--hot-reset"],
            ["-s", "03:00.0", "--json", "--link-disable"],
            ["-s", "03:00.0", "--json", "-w", "0x04", "0x7"],
        ):
            with self.assertRaises(SystemExit) as ctx:
                self.run_main_capture(argv)
            self.assertEqual(ctx.exception.code, 2)

    def test_text_dump_shows_decoded_fields(self):
        with patch.object(sp, "read_config", return_value=make_rich_cfg()):
            code, text = self.run_main_capture(["-s", "03:00.0", "-v"])
        self.assertEqual(code, 0)
        self.assertIn("Max link speed: 4 (16.0 GT/s (Gen4))", text)
        self.assertIn("Data Link Protocol Error", text)
        self.assertIn("Total VFs: 64", text)
        self.assertIn("Current size: 256 MiB", text)
        self.assertIn("Lane error status", text)
        self.assertIn("Downstream Port Containment (DPC)", text)


class TestCapEnd(unittest.TestCase):
    def test_cap_end_uses_next_higher_offset(self):
        offsets = [0x40, 0x50, 0x90]
        self.assertEqual(sp._cap_end(0x40, offsets, 256), 0x50)
        self.assertEqual(sp._cap_end(0x50, offsets, 256), 0x90)
        self.assertEqual(sp._cap_end(0x90, offsets, 256), 256)

    def test_descending_chain_bounds_pcie_decode(self):
        # Chain order need not ascend: PM at 0x50 -> PCIe at 0x40 -> end.
        # The PCIe decoder must stop at 0x50, not run to the config end
        # and decode the PM bytes as LinkCap2.
        cfg = bytearray(make_cfg())
        cfg[0x34] = 0x50  # caps pointer -> PM cap first
        cfg[0x50] = 0x01  # PM cap
        cfg[0x51] = 0x40  # next -> PCIe cap at 0x40 (descending)
        cfg[0x40] = 0x10  # PCIe cap
        cfg[0x41] = 0x00  # end of list
        struct.pack_into("<H", cfg, 0x40 + 0x02, 2)  # PCIe cap version 2
        # Nonzero garbage where LinkCap2 (0x40+0x2C) would land, inside
        # the PM cap's region past the 0x50 boundary.
        struct.pack_into("<I", cfg, 0x40 + 0x2C, 0xFFFFFFFF)
        caps = sp.decode_capabilities(bytes(cfg))
        pcie = [c for c in caps if c["id"] == 0x10]
        self.assertEqual(len(pcie), 1)
        self.assertNotIn("link_capabilities_2", pcie[0]["fields"])


def std_fields(cfg, cap_id):
    """Return the decoded fields dict for one standard Capability ID."""
    for entry in sp.decode_capabilities(cfg):
        if entry["id"] == cap_id:
            return entry["fields"]
    raise AssertionError(f"standard capability 0x{cap_id:02X} not found")


def make_std_caps_cfg():
    """Config with a long standard-capability chain exercising every
    standard decoder: PM -> MSI -> MSI-X -> VPD -> Bridge SSVID -> AF
    -> Vendor Specific -> PCI-X -> AGP -> SATA -> Slot ID -> Debug
    Port -> HyperTransport -> EA -> FPB."""
    cfg = bytearray(make_cfg())
    cfg[0x34] = 0x40

    def cap(off, cid, nxt):
        cfg[off] = cid
        cfg[off + 1] = nxt

    # PM at 0x40
    cap(0x40, 0x01, 0x48)
    struct.pack_into("<H", cfg, 0x42, 3 | (1 << 5) | (2 << 6) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 15))
    struct.pack_into("<H", cfg, 0x44, 2 | (1 << 8) | (5 << 9) | (2 << 13) | (1 << 15))
    cfg[0x46] = 0xC0
    cfg[0x47] = 0x42
    # MSI at 0x48 (64-bit + per-vector masking)
    cap(0x48, 0x05, 0x60)
    struct.pack_into("<H", cfg, 0x4A, 1 | (2 << 1) | (1 << 4) | (1 << 7) | (1 << 8) | (1 << 9))
    struct.pack_into("<I", cfg, 0x4C, 0xFEE00000)
    struct.pack_into("<I", cfg, 0x50, 0x00000002)
    struct.pack_into("<H", cfg, 0x54, 0x1234)
    struct.pack_into("<I", cfg, 0x58, 0b101)
    struct.pack_into("<I", cfg, 0x5C, 0b1000)
    # MSI-X at 0x60
    cap(0x60, 0x11, 0x6C)
    struct.pack_into("<H", cfg, 0x62, 15 | (1 << 14) | (1 << 15))
    struct.pack_into("<I", cfg, 0x64, 0x2000 | 2)
    struct.pack_into("<I", cfg, 0x68, 0x3000 | 2)
    # VPD at 0x6C
    cap(0x6C, 0x03, 0x74)
    struct.pack_into("<H", cfg, 0x6E, 0x1234 | (1 << 15))
    struct.pack_into("<I", cfg, 0x70, 0xDEADBEEF)
    # Bridge Subsystem Vendor ID at 0x74
    cap(0x74, 0x0D, 0x7C)
    struct.pack_into("<H", cfg, 0x78, 0x8086)
    struct.pack_into("<H", cfg, 0x7A, 0xABCD)
    # AF at 0x7C
    cap(0x7C, 0x13, 0x84)
    cfg[0x7E] = 0b11
    cfg[0x7F] = 0
    cfg[0x80] = 1
    # Vendor Specific at 0x84 (length 8)
    cap(0x84, 0x09, 0x8C)
    cfg[0x86] = 8
    cfg[0x87:0x8C] = bytes([1, 2, 3, 4, 5])
    # PCI-X at 0x8C
    cap(0x8C, 0x07, 0x94)
    struct.pack_into("<H", cfg, 0x8E, 1 | (1 << 1) | (2 << 2) | (3 << 4))
    struct.pack_into("<I", cfg, 0x90, 5 | (3 << 3) | (0x42 << 8) | (1 << 16) | (1 << 17))
    # AGP at 0x94
    cap(0x94, 0x02, 0xA0)
    struct.pack_into("<I", cfg, 0x98, 4 | (1 << 4) | (1 << 9) | (32 << 24))
    struct.pack_into("<I", cfg, 0x9C, 4 | (1 << 8))
    # SATA at 0xA0
    cap(0xA0, 0x12, 0xAC)
    struct.pack_into("<H", cfg, 0xA2, 3 | (2 << 4) | (4 << 8))
    struct.pack_into("<I", cfg, 0xA4, 0x11111111)
    struct.pack_into("<I", cfg, 0xA8, 0x22222222)
    # Slot ID at 0xAC
    cap(0xAC, 0x04, 0xB0)
    cfg[0xAE] = 7 | (1 << 5)
    cfg[0xAF] = 9
    # Debug Port at 0xB0
    cap(0xB0, 0x0A, 0xB8)
    struct.pack_into("<I", cfg, 0xB4, 0x2000 | 2)
    # HyperTransport at 0xB8 (subtype 3)
    cap(0xB8, 0x08, 0xC0)
    struct.pack_into("<H", cfg, 0xBA, (3 << 11) | 0x123)
    struct.pack_into("<I", cfg, 0xBC, 0xCAFEBABE)
    # EA at 0xC0 (1 entry, 3 dwords)
    cap(0xC0, 0x14, 0xD8)
    struct.pack_into("<H", cfg, 0xC2, 1)
    struct.pack_into("<H", cfg, 0xC4, 1)
    struct.pack_into("<I", cfg, 0xC8, 2 | (5 << 3) | (1 << 8) | (1 << 10) | (1 << 11) | (0x123 << 12))
    struct.pack_into("<I", cfg, 0xCC, 0xFE000000)
    struct.pack_into("<I", cfg, 0xD0, 0x0000000F)
    # FPB at 0xD8
    cap(0xD8, 0x15, 0x00)
    struct.pack_into("<I", cfg, 0xDC, 7 | (1 << 5))
    struct.pack_into("<I", cfg, 0xE0, 1)
    struct.pack_into("<I", cfg, 0xE4, 0xABC)
    struct.pack_into("<I", cfg, 0xE8, 0x123)
    struct.pack_into("<I", cfg, 0xEC, 0x456)
    struct.pack_into("<I", cfg, 0xF0, 0x789)
    return bytes(cfg)


class TestStandardCapDecoders(unittest.TestCase):
    def setUp(self):
        self.cfg = make_std_caps_cfg()

    def test_pm(self):
        fields = std_fields(self.cfg, 0x01)
        pmc = fields["power_management_capabilities"]
        self.assertEqual(pmc["version"], 3)
        self.assertTrue(pmc["d1_support"])
        self.assertTrue(pmc["d2_support"])
        self.assertEqual(pmc["pme_support_states"], ["D0", "D3cold"])
        self.assertEqual(pmc["aux_current_ma"], 100)
        pmcsr = fields["power_management_control_status"]
        self.assertEqual(pmcsr["power_state_name"], "D2")
        self.assertTrue(pmcsr["pme_enable"])
        self.assertTrue(pmcsr["pme_status"])
        self.assertEqual(pmcsr["data_select"], 5)
        self.assertTrue(fields["pmcsr_bridge_support_extension"]["bus_power_clock_control_enable"])
        self.assertEqual(fields["data"], 0x42)

    def test_msi_64bit_with_masking(self):
        fields = std_fields(self.cfg, 0x05)
        ctl = fields["message_control"]
        self.assertTrue(ctl["msi_enable"])
        self.assertEqual(ctl["multiple_message_capable_count"], 4)
        self.assertEqual(ctl["multiple_message_enable_count"], 2)
        self.assertTrue(ctl["address_64_bit_capable"])
        self.assertTrue(ctl["per_vector_masking_capable"])
        self.assertEqual(fields["message_address_full"], 0x2_FEE00000)
        self.assertEqual(fields["message_data"]["value"], 0x1234)
        self.assertEqual(fields["mask_bits"]["masked_vectors"], [0, 2])
        self.assertEqual(fields["pending_bits"]["pending_vectors"], [3])

    def test_msi_32bit_no_masking_layout(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<H", cfg, 0x72, 1)  # MSI control: enable only
        struct.pack_into("<I", cfg, 0x74, 0xFEE00000)
        struct.pack_into("<H", cfg, 0x78, 0xBEEF)
        fields = std_fields(bytes(cfg), 0x05)
        self.assertFalse(fields["message_control"]["address_64_bit_capable"])
        self.assertEqual(fields["message_data"]["value"], 0xBEEF)
        self.assertNotIn("mask_bits", fields)

    def test_msix(self):
        fields = std_fields(self.cfg, 0x11)
        ctl = fields["message_control"]
        self.assertEqual(ctl["table_size"], 16)
        self.assertTrue(ctl["function_mask"])
        self.assertTrue(ctl["msix_enable"])
        self.assertEqual(fields["table_offset_bir"]["bir"], 2)
        self.assertEqual(fields["table_offset_bir"]["table_offset_bytes"], 0x2000)
        self.assertEqual(fields["pba_offset_bir"]["pba_offset_bytes"], 0x3000)

    def test_vpd_and_bridge_subsystem(self):
        vpd = std_fields(self.cfg, 0x03)
        self.assertEqual(vpd["vpd_address"]["address"], 0x1234)
        self.assertTrue(vpd["vpd_address"]["flag"])
        self.assertEqual(vpd["vpd_data"]["value"], 0xDEADBEEF)
        bridge = std_fields(self.cfg, 0x0D)
        self.assertEqual(bridge["subsystem_vendor_id"], 0x8086)
        self.assertEqual(bridge["subsystem_vendor_name"], "Intel")
        self.assertEqual(bridge["subsystem_id"], 0xABCD)

    def test_af_vendor_specific_pcix_agp(self):
        af = std_fields(self.cfg, 0x13)
        self.assertTrue(af["af_capabilities"]["flr_supported"])
        self.assertTrue(af["af_status"]["transaction_pending"])
        vs = std_fields(self.cfg, 0x09)
        self.assertEqual(vs["length"], 8)
        self.assertEqual(vs["payload_hex"], "0102030405")
        pcix = std_fields(self.cfg, 0x07)
        self.assertEqual(pcix["pcix_status"]["bus_number"], 0x42)
        self.assertTrue(pcix["pcix_status"]["capable_133mhz"])
        agp = std_fields(self.cfg, 0x02)
        self.assertEqual(agp["agp_status"]["rate"], 4)
        self.assertTrue(agp["agp_command"]["agp_enable"])

    def test_sata_slot_debug_ht(self):
        sata = std_fields(self.cfg, 0x12)
        self.assertEqual(sata["sata_capabilities"]["major_revision"], 2)
        self.assertEqual(sata["sata_cr0"]["value"], 0x11111111)
        slot = std_fields(self.cfg, 0x04)
        self.assertEqual(slot["expansion_slot_register"]["number_of_expansion_slots"], 7)
        self.assertEqual(slot["chassis_number"], 9)
        dbg = std_fields(self.cfg, 0x0A)
        self.assertEqual(dbg["debug_port"]["bir"], 2)
        self.assertEqual(dbg["debug_port"]["offset_bytes"], 0x2000)
        ht = std_fields(self.cfg, 0x08)
        self.assertEqual(ht["ht_command"]["subtype"], 3)
        self.assertIn("Interrupt", ht["ht_command"]["subtype_name"])

    def test_ea_and_fpb(self):
        ea = std_fields(self.cfg, 0x14)
        self.assertEqual(ea["ea_capabilities"]["number_of_ea_entries"], 1)
        entry = ea["entries"][0]
        self.assertEqual(entry["header"]["bei"], 5)
        self.assertTrue(entry["header"]["primary"])
        self.assertTrue(entry["header"]["enabled"])
        self.assertEqual(entry["address_dwords"], ["0xFE000000", "0x0000000F"])
        fpb = std_fields(self.cfg, 0x15)
        self.assertEqual(fpb["fpb_capabilities"]["vector_count"], 7)
        self.assertTrue(fpb["fpb_control"]["fpb_enable"])
        self.assertEqual(fpb["vector_access_data"]["value"], 0x123)

    def test_generic_fallback_for_unknown_standard_cap(self):
        cfg = bytearray(make_cfg())
        cfg[0x70] = 0x06  # CompactPCI Hot Swap: no field decoder
        struct.pack_into("<I", cfg, 0x74, 0xAABBCCDD)
        fields = std_fields(bytes(cfg), 0x06)
        self.assertIn("raw_dwords", fields)


def make_ext_caps_cfg():
    """Config with a long Extended Capability chain exercising every
    Extended decoder added in the optimization round."""
    cfg = bytearray(make_cfg())
    # PCIe link x4 Gen4 so per-lane decoders are bounded to 4 lanes.
    struct.pack_into("<I", cfg, 0x50 + 0x0C, 4 | (8 << 4))
    struct.pack_into("<H", cfg, 0x50 + 0x12, 4 | (4 << 4) | (1 << 13))

    def ext(off, cid, nxt, ver=1):
        struct.pack_into("<I", cfg, off, cid | (ver << 16) | (nxt << 20))

    # VC at 0x100 (2 VCs)
    ext(0x100, 0x0002, 0x140)
    struct.pack_into("<I", cfg, 0x104, 1 | (1 << 4) | (2 << 8) | (3 << 10))
    struct.pack_into("<I", cfg, 0x108, 0x5A | (0x10 << 8))
    struct.pack_into("<H", cfg, 0x10C, 1 | (2 << 1))
    struct.pack_into("<H", cfg, 0x10E, 1)
    struct.pack_into("<I", cfg, 0x110, 0xAA)
    struct.pack_into("<I", cfg, 0x114, 0b101 | (1 << 16) | (1 << 31))
    struct.pack_into("<I", cfg, 0x118, 1 << 1)
    struct.pack_into("<I", cfg, 0x11C, 0xBB)
    struct.pack_into("<I", cfg, 0x120, 0b010 | (1 << 31))
    struct.pack_into("<I", cfg, 0x124, 0)
    # DSN at 0x140
    ext(0x140, 0x0003, 0x160)
    struct.pack_into("<I", cfg, 0x144, 0x55667788)
    struct.pack_into("<I", cfg, 0x148, 0x11223344)
    # Power Budgeting at 0x160
    ext(0x160, 0x0004, 0x180)
    cfg[0x164] = 3
    struct.pack_into("<I", cfg, 0x168, 25 | (2 << 8) | (1 << 10) | (0 << 13) | (2 << 15) | (1 << 17))
    # ARI at 0x180
    ext(0x180, 0x000E, 0x1A0)
    struct.pack_into("<H", cfg, 0x184, 1 | (1 << 1) | (9 << 8))
    struct.pack_into("<H", cfg, 0x186, 1 | (1 << 1) | (3 << 4))
    # ATS at 0x1A0
    ext(0x1A0, 0x000F, 0x1C0)
    struct.pack_into("<H", cfg, 0x1A4, 12)
    struct.pack_into("<H", cfg, 0x1A6, 3 | (1 << 15))
    # PRI at 0x1C0
    ext(0x1C0, 0x0013, 0x1E0)
    struct.pack_into("<H", cfg, 0x1C4, 1)
    struct.pack_into("<H", cfg, 0x1C6, (1 << 1) | (1 << 9))
    struct.pack_into("<I", cfg, 0x1C8, 256)
    struct.pack_into("<I", cfg, 0x1CC, 64)
    # PASID at 0x1E0
    ext(0x1E0, 0x001B, 0x200)
    struct.pack_into("<H", cfg, 0x1E4, (1 << 1) | (1 << 2) | (10 << 8))
    struct.pack_into("<H", cfg, 0x1E6, 1 | (1 << 1))
    # Multicast at 0x200
    ext(0x200, 0x0012, 0x240)
    struct.pack_into("<H", cfg, 0x204, 63 | (4 << 6) | (1 << 12) | (1 << 13))
    struct.pack_into("<H", cfg, 0x206, 5 | (8 << 6) | (1 << 12) | (1 << 15))
    struct.pack_into("<I", cfg, 0x208, 0x00000000)
    struct.pack_into("<I", cfg, 0x20C, 0x000000FF)
    struct.pack_into("<I", cfg, 0x210, 0b101)
    struct.pack_into("<I", cfg, 0x214, 0)
    struct.pack_into("<I", cfg, 0x218, 0b1000)
    struct.pack_into("<I", cfg, 0x21C, 0)
    struct.pack_into("<I", cfg, 0x220, 0)
    struct.pack_into("<I", cfg, 0x224, 0x000000AA)
    struct.pack_into("<I", cfg, 0x228, 0x1234)
    # DPA at 0x240
    ext(0x240, 0x0016, 0x280)
    struct.pack_into("<I", cfg, 0x244, 3 | (10 << 5) | (1 << 13) | (2 << 15))
    struct.pack_into("<I", cfg, 0x248, 0x77)
    cfg[0x24C] = 2 | (1 << 5)
    cfg[0x24D] = 1 | (1 << 5)
    cfg[0x250:0x254] = bytes([10, 20, 30, 40])
    # TPH at 0x280 (ST table in capability, 3 entries)
    ext(0x280, 0x0017, 0x2C0)
    struct.pack_into("<I", cfg, 0x284, 1 | (1 << 1) | (1 << 2) | (1 << 8) | (1 << 9) | (3 << 16))
    struct.pack_into("<I", cfg, 0x288, 2 | (1 << 8))
    struct.pack_into("<HHH", cfg, 0x28C, 0x111, 0x222, 0x333)
    # LTR at 0x2C0
    ext(0x2C0, 0x0018, 0x2E0)
    struct.pack_into("<H", cfg, 0x2C4, 100 | (1 << 10))
    struct.pack_into("<H", cfg, 0x2C6, 50 | (2 << 10))
    # PTM at 0x2E0
    ext(0x2E0, 0x001F, 0x300)
    cfg[0x2E4] = 0b111
    cfg[0x2E5] = 4
    cfg[0x2E8] = 1 | (1 << 1)
    cfg[0x2E9] = 8
    # VF Resizable BAR at 0x300
    ext(0x300, 0x0024, 0x320)
    struct.pack_into("<I", cfg, 0x304, 1 | (((1 << 0) | (1 << 3)) << 12))
    struct.pack_into("<I", cfg, 0x308, 1 | (3 << 8))
    # Data Link Feature at 0x320
    ext(0x320, 0x0025, 0x340)
    struct.pack_into("<I", cfg, 0x324, 1 | (1 << 31))
    struct.pack_into("<I", cfg, 0x328, 1)
    # PL16 at 0x340
    ext(0x340, 0x0026, 0x380)
    struct.pack_into("<I", cfg, 0x344, 1 | (1 << 1))
    struct.pack_into("<I", cfg, 0x34C, (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3))
    struct.pack_into("<I", cfg, 0x350, (1 << 2) | (1 << 5))
    # Lane Margining at 0x380
    ext(0x380, 0x0027, 0x400)
    struct.pack_into("<H", cfg, 0x384, 1 | (1 << 1) | (5 << 5) | (6 << 10))
    struct.pack_into("<H", cfg, 0x386, 1 | (1 << 1))
    struct.pack_into("<H", cfg, 0x388, 1 | (3 << 3) | (0xAB << 8))
    struct.pack_into("<H", cfg, 0x38A, 1 | (3 << 3) | (0xCD << 8))
    # Hierarchy ID at 0x400
    ext(0x400, 0x0028, 0x420)
    struct.pack_into("<I", cfg, 0x404, 0xBEEF)
    # NPEM at 0x420
    ext(0x420, 0x0029, 0x440)
    struct.pack_into("<I", cfg, 0x424, 1 | (1 << 1) | (1 << 3) | (1 << 4))
    struct.pack_into("<I", cfg, 0x428, 1 | (1 << 3))
    struct.pack_into("<I", cfg, 0x42C, 1 << 4)
    # PL32 at 0x440
    ext(0x440, 0x002A, 0x480)
    struct.pack_into("<I", cfg, 0x444, 1 | (1 << 2))
    struct.pack_into("<I", cfg, 0x44C, (1 << 0) | (1 << 4))
    # Alternate Protocol at 0x480 (2 entries)
    ext(0x480, 0x002B, 0x4C0)
    struct.pack_into("<I", cfg, 0x484, 2)
    struct.pack_into("<I", cfg, 0x48C, 0x42)
    struct.pack_into("<I", cfg, 0x494, 0x43)
    # SFI at 0x4C0
    ext(0x4C0, 0x002C, 0x500)
    struct.pack_into("<I", cfg, 0x4C4, 1 | (4 << 8))
    struct.pack_into("<I", cfg, 0x4C8, 1)
    struct.pack_into("<I", cfg, 0x4CC, 1)
    # DOE at 0x500
    ext(0x500, 0x002E, 0x540)
    struct.pack_into("<I", cfg, 0x504, 1 | (7 << 1))
    struct.pack_into("<I", cfg, 0x508, (1 << 1) | (1 << 31))
    struct.pack_into("<I", cfg, 0x50C, (1 << 0) | (1 << 31))
    struct.pack_into("<I", cfg, 0x510, 0xDEAD)
    struct.pack_into("<I", cfg, 0x514, 0xBEEF)
    # IDE at 0x540
    ext(0x540, 0x0030, 0x580)
    struct.pack_into("<I", cfg, 0x544, 0b11111111)
    struct.pack_into("<I", cfg, 0x548, 1 | (1 << 1))
    # DVSEC at 0x580 (length 0x14, payload 8 bytes)
    ext(0x580, 0x0023, 0x5C0)
    struct.pack_into("<I", cfg, 0x584, 0x8086 | (2 << 16) | (0x14 << 20))
    struct.pack_into("<H", cfg, 0x588, 0x1234)
    cfg[0x58C:0x594] = bytes([9, 8, 7, 6, 5, 4, 3, 2])
    # VSEC at 0x5C0 (length 0x10, payload 4 bytes)
    ext(0x5C0, 0x000B, 0x600)
    struct.pack_into("<I", cfg, 0x5C4, 0x144D | (1 << 16) | (0x10 << 20))
    struct.pack_into("<H", cfg, 0x5C8, 0x99)
    cfg[0x5CC:0x5D0] = bytes([1, 1, 2, 3])
    # RCECEA at 0x600
    ext(0x600, 0x0007, 0x620)
    struct.pack_into("<I", cfg, 0x604, (1 << 3) | (1 << 5))
    # RCRB at 0x620
    ext(0x620, 0x000A, 0x640)
    struct.pack_into("<H", cfg, 0x624, 0x8086)
    struct.pack_into("<H", cfg, 0x626, 0x4321)
    struct.pack_into("<I", cfg, 0x628, 0xFE100000)
    # FRS at 0x640
    ext(0x640, 0x0021, 0x660)
    struct.pack_into("<I", cfg, 0x644, 16)
    struct.pack_into("<I", cfg, 0x648, 1)
    struct.pack_into("<I", cfg, 0x64C, 3 | (1 << 8))
    # RTR at 0x660
    ext(0x660, 0x0022, 0x680)
    struct.pack_into("<I", cfg, 0x664, 10 | (2 << 8) | (20 << 16) | (1 << 24))
    struct.pack_into("<I", cfg, 0x668, 1 | (1 << 1))
    struct.pack_into("<I", cfg, 0x66C, 1)
    # PMUX at 0x680
    ext(0x680, 0x001A, 0x6A0)
    struct.pack_into("<I", cfg, 0x684, 1)
    struct.pack_into("<I", cfg, 0x688, 1)
    # LNR at 0x6A0
    ext(0x6A0, 0x001C, 0x6C0)
    struct.pack_into("<I", cfg, 0x6A4, 2)
    struct.pack_into("<I", cfg, 0x6A8, 1)
    # MR-IOV at 0x6C0
    ext(0x6C0, 0x0011, 0x700)
    struct.pack_into("<I", cfg, 0x6C4, 0x1)
    struct.pack_into("<I", cfg, 0x6C8, 1)
    struct.pack_into("<I", cfg, 0x6CC, 1)
    # MFVC at 0x700
    ext(0x700, 0x0008, 0x740)
    struct.pack_into("<I", cfg, 0x704, 2 | (1 << 3))
    # RCLD at 0x740
    ext(0x740, 0x0005, 0x780)
    struct.pack_into("<I", cfg, 0x744, 1 | (1 << 4) | (0x42 << 8))
    # RCILC at 0x780
    ext(0x780, 0x0006, 0x7C0)
    struct.pack_into("<I", cfg, 0x784, 1)
    struct.pack_into("<I", cfg, 0x788, 1)
    # CAC at 0x7C0 (generic fallback)
    ext(0x7C0, 0x000C, 0x800)
    struct.pack_into("<I", cfg, 0x7C4, 0xFEEDFACE)
    # Unknown ext cap at 0x800
    ext(0x800, 0x00FF, 0)
    struct.pack_into("<I", cfg, 0x804, 0x12345678)
    return bytes(cfg)


class TestExtendedCapDecoders2(unittest.TestCase):
    def setUp(self):
        self.cfg = make_ext_caps_cfg()

    def test_vc(self):
        fields = ext_fields(self.cfg, 0x0002)
        cap1 = fields["port_vc_capability_1"]
        self.assertEqual(cap1["extended_vc_count"], 1)
        self.assertEqual(cap1["reference_clock"], 2)
        resources = fields["vc_resources"]
        self.assertEqual(len(resources), 2)
        self.assertEqual(resources[0]["control"]["tc_vc_map_tcs"], [0, 2])
        self.assertTrue(resources[0]["control"]["vc_enable"])
        self.assertTrue(resources[0]["status"]["vc_negotiation_pending"])
        self.assertFalse(resources[1]["status"]["vc_negotiation_pending"])

    def test_dsn_and_power_budget(self):
        dsn = ext_fields(self.cfg, 0x0003)
        self.assertEqual(dsn["serial_number"], 0x11223344_55667788)
        self.assertEqual(dsn["serial_number_eui64"], "11-22-33-44-55-66-77-88")
        pb = ext_fields(self.cfg, 0x0004)
        self.assertEqual(pb["data_select"], 3)
        self.assertEqual(pb["data"]["base_power"], 25)
        self.assertAlmostEqual(pb["data"]["base_power_watts"], 2.5)
        self.assertEqual(pb["data"]["pm_state_name"], "D0")

    def test_ari_ats_pri_pasid(self):
        ari = ext_fields(self.cfg, 0x000E)
        self.assertEqual(ari["ari_capability"]["next_function_number"], 9)
        self.assertEqual(ari["ari_control"]["function_group"], 3)
        ats = ext_fields(self.cfg, 0x000F)
        self.assertEqual(ats["ats_capability"]["invalidate_queue_depth"], 12)
        self.assertEqual(ats["ats_control"]["smallest_translation_unit_bytes"], 32768)
        self.assertTrue(ats["ats_control"]["enable"])
        pri = ext_fields(self.cfg, 0x0013)
        self.assertTrue(pri["pri_control"]["enable"])
        self.assertTrue(pri["pri_status"]["stopped"])
        self.assertEqual(pri["outstanding_page_request_capacity"], 256)
        pasid = ext_fields(self.cfg, 0x001B)
        self.assertEqual(pasid["pasid_capability"]["max_pasid_width"], 10)
        self.assertEqual(pasid["pasid_capability"]["max_pasids"], 1024)
        self.assertTrue(pasid["pasid_control"]["pasid_enable"])

    def test_multicast(self):
        fields = ext_fields(self.cfg, 0x0012)
        self.assertEqual(fields["multicast_capability"]["max_multicast_group"], 63)
        self.assertTrue(fields["multicast_control"]["multicast_enable"])
        self.assertEqual(fields["multicast_base_address"], 0xFF_00000000)
        self.assertEqual(fields["multicast_receive"]["receive_groups"], [0, 2])
        self.assertEqual(fields["multicast_block_all"]["blocked_groups"], [3])
        self.assertEqual(fields["multicast_overlay_size"]["value"], 0x1234)

    def test_dpa_tph_ltr_ptm(self):
        dpa = ext_fields(self.cfg, 0x0016)
        self.assertEqual(dpa["dpa_capability"]["substate_max"], 3)
        self.assertEqual(
            [a["power_allocation"] for a in dpa["power_allocation_array"]],
            [10, 20, 30, 40],
        )
        tph = ext_fields(self.cfg, 0x0017)
        self.assertEqual(tph["tph_requester_capability"]["st_table_size"], 3)
        self.assertEqual(tph["tph_requester_control"]["st_mode_select_name"], "Device Specific Mode")
        self.assertEqual([e["steering_tag"] for e in tph["st_table"]], [0x111, 0x222, 0x333])
        ltr = ext_fields(self.cfg, 0x0018)
        self.assertEqual(ltr["max_snoop_latency"]["latency_ns"], 100 << 5)
        self.assertEqual(ltr["max_no_snoop_latency"]["latency_ns"], 50 << 10)
        ptm = ext_fields(self.cfg, 0x001F)
        self.assertTrue(ptm["ptm_capability"]["root_capable"])
        self.assertEqual(ptm["local_clock_granularity_ns"], 4)
        self.assertTrue(ptm["ptm_control"]["root_select"])

    def test_vf_rebar_dl_feature_pl16_margining(self):
        vf = ext_fields(self.cfg, 0x0024)
        self.assertEqual(vf["number_of_vf_resizable_bars"], 1)
        self.assertEqual(vf["bars"][0]["vf_bar_index"], 1)
        self.assertEqual(vf["bars"][0]["supported_sizes"], ["1 MiB", "8 MiB"])
        self.assertEqual(vf["bars"][0]["current_size"], "8 MiB")
        dl = ext_fields(self.cfg, 0x0025)
        self.assertTrue(dl["data_link_feature_capabilities"]["local_scaled_flow_control_supported"])
        self.assertTrue(dl["data_link_feature_status"]["remote_scaled_flow_control_supported"])
        pl16 = ext_fields(self.cfg, 0x0026)
        self.assertTrue(pl16["pl16_status"]["equalization_16gts_complete"])
        self.assertEqual(
            pl16["local_data_parity_mismatch_status"]["lanes_with_mismatch"], [2, 5]
        )
        margining = ext_fields(self.cfg, 0x0027)
        self.assertEqual(len(margining["lanes"]), 4)
        self.assertEqual(margining["lanes"][0]["control"]["margin_payload"], 0xAB)
        self.assertEqual(margining["lanes"][0]["status"]["margin_payload"], 0xCD)

    def test_hierarchy_npem_pl32_altproto(self):
        hid = ext_fields(self.cfg, 0x0028)
        self.assertEqual(hid["hierarchy_id_capability"]["hierarchy_id"], 0xBEEF)
        npem = ext_fields(self.cfg, 0x0029)
        self.assertTrue(npem["npem_capability"]["locate_capable"])
        self.assertTrue(npem["npem_control"]["locate_enable"])
        self.assertTrue(npem["npem_status"]["fail_status"])
        pl32 = ext_fields(self.cfg, 0x002A)
        self.assertTrue(pl32["pl32_capability"]["alternate_protocols_supported"])
        self.assertTrue(pl32["pl32_status"]["link_equalization_request_32gts"])
        alt = ext_fields(self.cfg, 0x002B)
        self.assertEqual(alt["alternate_protocol_capability"]["alternate_protocol_count"], 2)
        self.assertEqual([e["protocol_id"] for e in alt["entries"]], [0x42, 0x43])

    def test_sfi_doe_ide(self):
        sfi = ext_fields(self.cfg, 0x002C)
        self.assertTrue(sfi["sfi_capability"]["sfi_capable"])
        self.assertTrue(sfi["sfi_status"]["sfi_active"])
        doe = ext_fields(self.cfg, 0x002E)
        self.assertEqual(doe["doe_capability"]["interrupt_message_number"], 7)
        self.assertTrue(doe["doe_control"]["go"])
        self.assertTrue(doe["doe_status"]["data_object_ready"])
        ide = ext_fields(self.cfg, 0x0030)
        self.assertTrue(ide["ide_capability"]["link_ide_supported"])
        self.assertTrue(ide["ide_capability"]["key_management_supported"])
        self.assertTrue(ide["ide_control"]["selective_ide_enable"])

    def test_dvsec_vsec_rcecea_rcrb(self):
        dvsec = ext_fields(self.cfg, 0x0023)
        self.assertEqual(dvsec["header"]["vendor_name"], "Intel")
        self.assertEqual(dvsec["header"]["length"], 0x14)
        self.assertEqual(dvsec["vsec_id"], 0x1234)
        self.assertEqual(dvsec["payload_hex"], "0908070605040302")
        vsec = ext_fields(self.cfg, 0x000B)
        self.assertEqual(vsec["header"]["vendor_name"], "Samsung Electronics")
        self.assertEqual(vsec["payload_hex"], "01010203")
        rcecea = ext_fields(self.cfg, 0x0007)
        self.assertEqual(rcecea["endpoint_association_bitmap"]["associated_buses"], [3, 5])
        rcrb = ext_fields(self.cfg, 0x000A)
        self.assertEqual(rcrb["vendor_name"], "Intel")
        self.assertEqual(rcrb["rcrb_base_address"]["base_address"], 0xFE100000)

    def test_frs_rtr_pmux_lnr_mriov_mfvc_rcld_rcilc(self):
        frs = ext_fields(self.cfg, 0x0021)
        self.assertEqual(frs["frs_capability"]["frs_queue_max_depth"], 16)
        self.assertTrue(frs["frs_status"]["frs_overflow"])
        rtr = ext_fields(self.cfg, 0x0022)
        self.assertEqual(rtr["readiness_time_reporting_capability"]["reset_time_value"], 10)
        self.assertTrue(rtr["readiness_time_reporting_status"]["reset_time_valid"])
        self.assertTrue(ext_fields(self.cfg, 0x001A)["pmux_control"]["pmux_enable"])
        self.assertEqual(ext_fields(self.cfg, 0x001C)["ln_requester_capability"]["ln_cls"], 2)
        self.assertTrue(ext_fields(self.cfg, 0x0011)["mriov_control"]["mr_enable"])
        self.assertTrue(ext_fields(self.cfg, 0x0008)["port_mfvc_capability_1"]["function_groups_capable"])
        self.assertEqual(ext_fields(self.cfg, 0x0005)["entries"][0]["target_bus"], 0x42)
        self.assertTrue(ext_fields(self.cfg, 0x0006)["links"][0]["status"]["link_active"])

    def test_generic_fallbacks(self):
        cac = ext_fields(self.cfg, 0x000C)
        self.assertEqual(cac["raw_dwords"][0]["value"], 0xFEEDFACE)
        unknown = ext_fields(self.cfg, 0x00FF)
        self.assertEqual(unknown["raw_dwords"][0]["value"], 0x12345678)
        decoded = sp.decode_config(self.cfg, "03:00.0")
        json.dumps(decoded)  # whole decode must stay JSON-serializable


class TestAerAndLinkSummary(unittest.TestCase):
    def test_aer_summary_rich_cfg(self):
        summary = ext_fields(make_rich_cfg(), 0x0001)["summary"]
        self.assertTrue(summary["errors_present"])
        self.assertTrue(summary["active_errors_present"])
        self.assertEqual(summary["severity"], "fatal")
        self.assertEqual(summary["fatal_errors"], ["Completion Timeout"])
        self.assertEqual(summary["nonfatal_errors"], ["Data Link Protocol Error"])
        # Poisoned TLP is in Mask but not in Status: not active.
        self.assertNotIn("Poisoned TLP Received", summary["active_uncorrectable_errors"])
        self.assertEqual(summary["first_error_name"], "Data Link Protocol Error")

    def test_aer_summary_clean_and_masked(self):
        clean = sp.summarize_aer_fields(0, 0, 0, 0, 0, 0, 0)
        self.assertFalse(clean["errors_present"])
        self.assertEqual(clean["severity"], "none")
        masked = sp.summarize_aer_fields(1 << 4, 1 << 4, 0, 1 << 6, 1 << 6, 4, 0)
        self.assertTrue(masked["errors_present"])
        self.assertFalse(masked["active_errors_present"])
        self.assertEqual(masked["masked_uncorrectable_errors"], ["Data Link Protocol Error"])

    def test_link_summary_downgrade_warnings(self):
        decoded = sp.decode_config(make_rich_cfg(), "03:00.0")
        link = decoded["summary"]["link"]
        self.assertTrue(link["speed_downgraded"])
        self.assertTrue(link["width_downgraded"])
        self.assertTrue(link["link_up"])
        self.assertGreater(link["max_bandwidth_gbps_approx"], link["current_bandwidth_gbps_approx"])
        self.assertFalse(decoded["summary"]["healthy"])
        self.assertTrue(any("downgraded" in w for w in decoded["summary"]["warnings"]))
        self.assertTrue(any("AER" in w for w in decoded["summary"]["warnings"]))

    def test_link_summary_no_downgrade(self):
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<H", cfg, 0x50 + 0x12, 4 | (16 << 4) | (1 << 13))
        struct.pack_into("<I", cfg, 0x100 + 0x04, 0)  # clear AER uncor
        struct.pack_into("<I", cfg, 0x100 + 0x10, 0)  # clear AER cor
        decoded = sp.decode_config(bytes(cfg), "03:00.0")
        link = decoded["summary"]["link"]
        self.assertFalse(link["speed_downgraded"])
        self.assertFalse(link["width_downgraded"])
        self.assertEqual(link["warnings"], [])

    def test_all_zero_link_registers_no_summary(self):
        # make_cfg() has a PCIe cap with zeroed link registers (like a
        # host bridge): no link summary and no spurious warnings.
        decoded = sp.decode_config(make_cfg(), "00:00.0")
        self.assertNotIn("link", decoded["summary"])

    def test_link_down_warning(self):
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<H", cfg, 0x50 + 0x12, 0)  # link down
        link = sp.decode_config(bytes(cfg))["summary"]["link"]
        self.assertFalse(link["link_up"])
        self.assertTrue(any("not active" in w for w in link["warnings"]))


class TestHeaderExtras(unittest.TestCase):
    def test_command_status_bist_decode(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<H", cfg, 0x04, 0x0007 | (1 << 10))
        struct.pack_into("<H", cfg, 0x06, 0x0010 | (1 << 13) | (2 << 9))
        cfg[0x0F] = (1 << 7) | 3
        header = sp.decode_header(bytes(cfg))
        self.assertTrue(header["command_decoded"]["bus_master_enable"])
        self.assertTrue(header["command_decoded"]["interrupt_disable"])
        self.assertTrue(header["status_decoded"]["received_master_abort"])
        self.assertEqual(header["status_decoded"]["devsel_timing_name"], "Slow")
        self.assertTrue(header["bist_decoded"]["bist_capable"])
        self.assertEqual(header["bist_decoded"]["completion_code"], 3)

    def test_rom_bar_decode(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<I", cfg, 0x30, 0xFE100001)
        header = sp.decode_header(bytes(cfg))
        self.assertTrue(header["expansion_rom"]["enabled"])
        self.assertEqual(header["expansion_rom"]["address"], 0xFE100000)

    def test_bridge_windows(self):
        cfg = bytearray(make_cfg(header_type=1))
        struct.pack_into("<H", cfg, 0x20, 0xFE00)  # memory base
        struct.pack_into("<H", cfg, 0x22, 0xFE0F)  # memory limit
        struct.pack_into("<H", cfg, 0x24, 0x2001)  # prefetch base, 64-bit decode
        struct.pack_into("<H", cfg, 0x26, 0x200F)  # prefetch limit
        struct.pack_into("<I", cfg, 0x28, 1)  # prefetch base upper
        struct.pack_into("<I", cfg, 0x2C, 1)  # prefetch limit upper
        cfg[0x1C] = 0x31  # IO base, 32-bit decode
        cfg[0x1D] = 0x31  # IO limit
        struct.pack_into("<H", cfg, 0x30, 1)  # IO base upper
        struct.pack_into("<H", cfg, 0x32, 1)  # IO limit upper
        windows = sp.decode_header(bytes(cfg))["windows"]
        self.assertEqual(windows["memory"]["base"], 0xFE000000)
        self.assertEqual(windows["memory"]["limit"], 0xFE0FFFFF)
        self.assertEqual(windows["memory"]["size_bytes"], 0x100000)
        self.assertEqual(windows["prefetchable_memory"]["base"], 0x1_20000000)
        self.assertEqual(windows["prefetchable_memory"]["limit"], 0x1_200FFFFF)
        self.assertEqual(windows["io"]["base"], 0x13000)
        self.assertEqual(windows["io"]["limit"], 0x13FFF)
        self.assertTrue(windows["io_32bit_decode"])

    def test_disabled_bridge_window_is_none(self):
        cfg = bytearray(make_cfg(header_type=1))
        struct.pack_into("<H", cfg, 0x20, 0xFE00)  # base above limit: disabled
        struct.pack_into("<H", cfg, 0x22, 0x0000)
        header = sp.decode_header(bytes(cfg))
        self.assertIsNone(header["windows"]["memory"])

    def test_rebar_enriches_bar_range(self):
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<I", cfg, 0x10, 0xC0000004)
        struct.pack_into("<I", cfg, 0x14, 0)
        decoded = sp.decode_config(bytes(cfg), "03:00.0")
        bar0 = decoded["header"]["bars"][0]
        self.assertEqual(bar0["size_bytes"], 256 << 20)
        self.assertEqual(bar0["address_range"], "0xC0000000-0xCFFFFFFF")
        self.assertTrue(bar0["resizable"])
        summary_bar = decoded["summary"]["bars"][0]
        self.assertEqual(summary_bar["address_range"], "0xC0000000-0xCFFFFFFF")


class TestVendorNames(unittest.TestCase):
    def test_builtin_lookup(self):
        self.assertEqual(sp.lookup_vendor_name(0x8086), "Intel")
        self.assertEqual(sp.lookup_vendor_name(0x144D), "Samsung Electronics")
        self.assertIn("Unknown vendor", sp.lookup_vendor_name(0xFFFF))

    def test_pci_ids_parse_and_override(self):
        text = (
            "# comment\n"
            "8086  Intel Corporation\n"
            "\t1234  Test Device\n"
            "\t\t8086 0001  Subsystem Entry\n"
            "144d  Samsung Electronics Co Ltd\n"
            "C 01  Mass storage controller\n"
        )
        table = sp.parse_pci_ids_text(text)
        self.assertEqual(table[(0x8086, None)], "Intel Corporation")
        self.assertEqual(table[(0x8086, 0x1234)], "Test Device")
        self.assertNotIn((0x8086, 0x0001), table)
        decoded = sp.decode_config(make_cfg(), "03:00.0", pci_ids=table)
        self.assertEqual(decoded["device"]["vendor_name"], "Intel Corporation")
        self.assertEqual(decoded["device"]["device_name"], "Test Device")

    def test_class_names_extended(self):
        self.assertEqual(sp.class_name(0x06, 0x04, 0), "Bridge / PCI Bridge")
        self.assertEqual(sp.class_name(0x0C, 0x03, 0x30), "Serial Bus / USB Controller / xHCI")
        self.assertEqual(sp.class_name(0x01, 0x08, 0x02), "Mass Storage / NVM / NVMe")


def make_fake_sysfs(tmp):
    """Build a synthetic sysfs PCI tree: host bridge + root port +
    NVMe endpoint behind it. Returns the devices root path."""
    pci_root = os.path.join(tmp, "bus", "pci")
    devices = os.path.join(pci_root, "devices")
    drivers = os.path.join(pci_root, "drivers")
    os.makedirs(devices)
    for driver in ("nvme", "pcieport"):
        ddir = os.path.join(drivers, driver)
        os.makedirs(ddir)
        for name in ("unbind", "bind"):
            with open(os.path.join(ddir, name), "w") as f:
                f.write("")
    with open(os.path.join(pci_root, "rescan"), "w") as f:
        f.write("")
    os.makedirs(os.path.join(pci_root, "iommu_groups", "12"))

    def device(bdf, class_code, vendor, device_id, cfg, extra=None, driver=None):
        path = os.path.join(devices, bdf)
        os.makedirs(path)
        files = {
            "vendor": f"0x{vendor:04x}",
            "device": f"0x{device_id:04x}",
            "class": f"0x{class_code:06x}",
            "revision": "0x01",
            "enable": "1",
            "power_state": "D0",
            "subsystem_vendor": "0x8086",
            "subsystem_device": "0x0001",
        }
        if extra:
            files.update(extra)
        for name, content in files.items():
            with open(os.path.join(path, name), "w") as f:
                f.write(content)
        with open(os.path.join(path, "config"), "wb") as f:
            f.write(cfg)
        for name in ("remove", "rescan"):
            with open(os.path.join(path, name), "w") as f:
                f.write("")
        if driver:
            os.symlink(os.path.join("..", "..", "drivers", driver), os.path.join(path, "driver"))
        return path

    host_cfg = bytearray(make_cfg(header_type=0))
    host_cfg[0x0B] = 0x06
    host_cfg[0x0A] = 0x00
    device("0000:00:00.0", 0x060000, 0x8086, 0x1234, bytes(host_cfg))

    bridge_cfg = bytearray(make_cfg(header_type=1))
    bridge_cfg[0x0B] = 0x06
    bridge_cfg[0x0A] = 0x04
    device(
        "0000:00:01.0",
        0x060400,
        0x8086,
        0x5678,
        bytes(bridge_cfg),
        extra={"secondary_bus_number": "3", "subordinate_bus_number": "3"},
        driver="pcieport",
    )

    ep_cfg = bytearray(make_cfg())
    struct.pack_into("<HH", ep_cfg, 0x00, 0x144D, 0xA808)
    struct.pack_into("<I", ep_cfg, 0x10, 0xFE000004)  # BAR0 Mem64
    struct.pack_into("<I", ep_cfg, 0x14, 0)
    struct.pack_into("<I", ep_cfg, 0x30, 0xFE100001)  # ROM enabled
    struct.pack_into("<I", ep_cfg, 0x50 + 0x0C, 4 | (8 << 4))  # Gen4 x8 capable
    struct.pack_into("<H", ep_cfg, 0x50 + 0x12, 3 | (4 << 4) | (1 << 13))  # Gen3 x4 now
    resource_lines = [
        "0x00000000fe000000 0x00000000fe00ffff 0x0000000000102200",
        "0x0000000000000000 0x0000000000000000 0x0000000000000000",
        "0x0000000000000000 0x0000000000000000 0x0000000000000000",
        "0x0000000000000000 0x0000000000000000 0x0000000000000000",
        "0x0000000000000000 0x0000000000000000 0x0000000000000000",
        "0x0000000000000000 0x0000000000000000 0x0000000000000000",
        "0x00000000fe100000 0x00000000fe10ffff 0x0000000000000200",
    ]
    ep_path = device(
        "0000:03:00.0",
        0x010802,
        0x144D,
        0xA808,
        bytes(ep_cfg),
        extra={
            "numa_node": "1",
            "current_link_speed": "8.0 GT/s PCIe",
            "current_link_width": "4",
            "max_link_speed": "16.0 GT/s PCIe",
            "max_link_width": "8",
            "resource": "\n".join(resource_lines),
        },
        driver="nvme",
    )
    os.symlink(os.path.join("..", "..", "iommu_groups", "12"), os.path.join(ep_path, "iommu_group"))
    return devices


class TestSysfsContext(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = make_fake_sysfs(self.tmp)

    def test_device_context(self):
        ctx = sp.get_device_context("03:00.0", self.root)
        self.assertTrue(ctx["exists"])
        self.assertEqual(ctx["driver"], "nvme")
        self.assertTrue(ctx["driver_bound"])
        self.assertEqual(ctx["iommu_group"], "12")
        self.assertEqual(ctx["numa_node"], 1)
        self.assertEqual(ctx["vendor_id"], 0x144D)
        self.assertEqual(ctx["class_name"], "Mass Storage / NVM / NVMe")
        self.assertEqual(ctx["current_link_speed_gtps"], 8.0)
        self.assertEqual(ctx["max_link_width"], 8)
        self.assertTrue(ctx["remove_supported"])

    def test_missing_device_context(self):
        ctx = sp.get_device_context("05:00.0", self.root)
        self.assertFalse(ctx["exists"])

    def test_resource_parse_and_bar_enrichment(self):
        ctx = sp.get_device_context("03:00.0", self.root)
        res0 = ctx["resources"][0]
        self.assertEqual(res0["size_bytes"], 0x10000)
        self.assertTrue(res0["mem_64"])
        self.assertTrue(res0["prefetchable"])
        cfg = sp.read_config("03:00.0", sysfs_root=self.root)
        decoded = sp.decode_config(cfg, "03:00.0")
        sp.enrich_bars_with_resources(decoded["header"], ctx)
        bar0 = decoded["header"]["bars"][0]
        self.assertEqual(bar0["size_bytes"], 0x10000)
        self.assertEqual(bar0["address_range"], "0xFE000000-0xFE00FFFF")
        self.assertEqual(bar0["size_source"], "sysfs_resource")
        self.assertEqual(decoded["header"]["expansion_rom"]["size_bytes"], 0x10000)

    def test_short_config_read_warns(self):
        short_path = os.path.join(self.root, "0000:03:00.0", "config")
        with open(short_path, "wb") as f:
            f.write(make_cfg(size=256))
        data, warnings = sp.read_config_detailed("03:00.0", self.root)
        self.assertEqual(len(data), 256)
        self.assertTrue(any("256" in w for w in warnings))


class TestTopology(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = make_fake_sysfs(self.tmp)

    def test_topology_structure(self):
        topology = sp.build_topology(self.root)
        self.assertEqual(topology["device_count"], 3)
        root_bdfs = [r["bdf"] for r in topology["roots"]]
        self.assertIn("0000:00:00.0", root_bdfs)
        self.assertIn("0000:00:01.0", root_bdfs)
        bridge = next(r for r in topology["roots"] if r["bdf"] == "0000:00:01.0")
        self.assertTrue(bridge["is_bridge"])
        self.assertEqual([c["bdf"] for c in bridge["children"]], ["0000:03:00.0"])
        endpoint = bridge["children"][0]
        self.assertEqual(endpoint["driver"], "nvme")
        self.assertEqual(endpoint["vendor_name"], "Samsung Electronics")
        self.assertTrue(endpoint["link"]["warnings"])  # Gen3 x4 vs Gen4 x8

    def test_topology_render_and_subtree(self):
        topology = sp.build_topology(self.root)
        text = sp.render_topology(topology)
        self.assertIn("0000:03:00.0", text)
        self.assertIn("└──", text)
        subtree = sp.render_topology(topology, "00:01.0")
        self.assertTrue(subtree.startswith("0000:00:01.0"))
        self.assertIn("0000:03:00.0", subtree)
        self.assertNotIn("0000:00:00.0", subtree)


class TestSnapshotDiff(unittest.TestCase):
    def test_snapshot_roundtrip_and_diff(self):
        old = sp.make_snapshot(
            "03:00.0",
            cfg=make_rich_cfg(),
            include_system=False,
            timestamp="2026-12-19T00:00:00+00:00",
        )
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<H", cfg, 0x50 + 0x12, 4 | (16 << 4) | (1 << 13))  # link fixed
        struct.pack_into("<I", cfg, 0x100 + 0x04, 0)  # AER uncor cleared
        struct.pack_into("<I", cfg, 0x100 + 0x10, 0)  # AER cor cleared
        new = sp.make_snapshot(
            "03:00.0",
            cfg=bytes(cfg),
            include_system=False,
            timestamp="2026-12-19T01:00:00+00:00",
        )
        with tempfile.TemporaryDirectory() as tmp:
            old_path = os.path.join(tmp, "old.json")
            new_path = os.path.join(tmp, "new.json")
            sp.save_snapshot(old, old_path)
            sp.save_snapshot(new, new_path)
            loaded_old = sp.load_snapshot(old_path)
            loaded_new = sp.load_snapshot(new_path)
        self.assertEqual(loaded_old["schema_version"], sp.SNAPSHOT_SCHEMA_VERSION)
        diff = sp.diff_snapshots(loaded_old, loaded_new)
        self.assertTrue(diff["has_changes"])
        self.assertTrue(diff["summary"]["link_changes"])
        self.assertTrue(diff["summary"]["aer_changes"])
        self.assertTrue(any("current_link_speed" in c["path"] for c in diff["changes"]))
        text = sp.render_diff(diff)
        self.assertIn("change(s)", text)

    def test_identical_snapshots_no_changes(self):
        snap = sp.make_snapshot("03:00.0", cfg=make_rich_cfg(), include_system=False)
        diff = sp.diff_snapshots(snap, snap)
        self.assertFalse(diff["has_changes"])
        self.assertIn("No changes", sp.render_diff(diff))

    def test_snapshot_with_system_enriches_bars(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fake_sysfs(tmp)
            snap = sp.make_snapshot("03:00.0", sysfs_root=root)
        self.assertEqual(snap["system"]["driver"], "nvme")
        bar0 = snap["decode"]["header"]["bars"][0]
        self.assertEqual(bar0["size_bytes"], 0x10000)
        self.assertTrue(snap["decode"]["summary"]["warnings"])

    def test_load_snapshot_rejects_garbage(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.json")
            with open(path, "w") as f:
                f.write("{}")
            with self.assertRaises(ValueError):
                sp.load_snapshot(path)


class TestWatch(unittest.TestCase):
    def test_watch_emits_baseline_and_changes_only(self):
        rich = make_rich_cfg()
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<H", cfg, 0x50 + 0x12, 4 | (16 << 4) | (1 << 13))
        sequence = iter([rich, rich, bytes(cfg)])
        outputs = []
        events = sp.watch_device(
            "03:00.0",
            interval=0,
            count=3,
            read_config_fn=lambda bdf: next(sequence),
            sleep_fn=lambda s: None,
            output_fn=outputs.append,
        )
        self.assertEqual(events, 1)
        self.assertEqual(len(outputs), 2)
        self.assertIn("baseline", outputs[0])
        self.assertIn("changed", outputs[1])
        self.assertIn("link", outputs[1])

    def test_watch_json_lines(self):
        rich = make_rich_cfg()
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<I", cfg, 0x100 + 0x04, 1 << 18)  # new AER error
        sequence = iter([rich, bytes(cfg)])
        outputs = []
        events = sp.watch_device(
            "03:00.0",
            interval=0,
            count=2,
            read_config_fn=lambda bdf: next(sequence),
            sleep_fn=lambda s: None,
            output_fn=outputs.append,
            json_lines=True,
        )
        self.assertEqual(events, 1)
        baseline = json.loads(outputs[0])
        change = json.loads(outputs[1])
        self.assertEqual(baseline["event"], "baseline")
        self.assertEqual(change["event"], "change")
        self.assertIn("aer", change["changed"])

    def test_watch_state_extraction(self):
        state = sp.extract_watch_state(sp.decode_config(make_rich_cfg(), "03:00.0"))
        self.assertEqual(state["link"]["negotiated_link_width"], 8)
        self.assertEqual(state["aer"]["summary_severity"], "fatal")
        self.assertIn("Completion Timeout", state["aer"]["active_uncorrectable_errors"])


class TestGuardedOps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.root = make_fake_sysfs(self.tmp)
        self.pci_root = os.path.dirname(self.root)

    def read_file(self, *parts):
        with open(os.path.join(*parts)) as f:
            return f.read()

    def test_remove_host_bridge_always_refused(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(sp.remove_device("00:00.0", yes=True, force=True, sysfs_root=self.root))
        self.assertEqual(self.read_file(self.root, "0000:00:00.0", "remove"), "")

    def test_remove_bridge_requires_force(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(sp.remove_device("00:01.0", yes=True, sysfs_root=self.root))
            self.assertTrue(
                sp.remove_device("00:01.0", yes=True, force=True, sysfs_root=self.root)
            )
        self.assertEqual(self.read_file(self.root, "0000:00:01.0", "remove"), "1")

    def test_remove_driver_bound_requires_unbind_or_force(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(sp.remove_device("03:00.0", yes=True, sysfs_root=self.root))
            self.assertTrue(sp.unbind_driver("03:00.0", yes=True, sysfs_root=self.root))
        self.assertEqual(
            self.read_file(self.pci_root, "drivers", "nvme", "unbind"), "0000:03:00.0"
        )
        # Simulate the kernel dropping the driver symlink after unbind.
        os.unlink(os.path.join(self.root, "0000:03:00.0", "driver"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(sp.remove_device("03:00.0", yes=True, sysfs_root=self.root))
        self.assertEqual(self.read_file(self.root, "0000:03:00.0", "remove"), "1")

    def test_remove_missing_device(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(sp.remove_device("05:00.0", yes=True, sysfs_root=self.root))

    def make_rootfs_on_endpoint(self):
        """Point the fake root filesystem at the NVMe endpoint."""
        block_dir = os.path.join(self.tmp, "dev", "block")
        os.makedirs(block_dir)
        target = os.path.join(
            self.tmp, "devices", "pci0000:00", "0000:00:01.0",
            "0000:03:00.0", "nvme", "nvme0", "nvme0n1", "nvme0n1p2")
        os.makedirs(target)
        os.symlink(target, os.path.join(block_dir, "259:2"))
        mounts = os.path.join(self.tmp, "mounts")
        with open(mounts, "w") as f:
            f.write("/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n")
        return mounts

    def test_rootfs_chain_resolution(self):
        mounts = self.make_rootfs_on_endpoint()
        self.assertEqual(
            sp.rootfs_pci_bdfs(self.root, mounts),
            {"0000:00:01.0", "0000:03:00.0"})
        self.assertEqual(sp.rootfs_pci_bdfs(self.root, "/dev/null"), set())

    def test_remove_rootfs_device_always_refused(self):
        mounts = self.make_rootfs_on_endpoint()
        with contextlib.redirect_stdout(io.StringIO()):
            # Endpoint and its upstream root port: refused even
            # with force, and nothing is written.
            self.assertFalse(sp.remove_device(
                "03:00.0", yes=True, force=True,
                sysfs_root=self.root, mounts_path=mounts))
            self.assertFalse(sp.remove_device(
                "00:01.0", yes=True, force=True,
                sysfs_root=self.root, mounts_path=mounts))
            self.assertFalse(sp.link_disable(
                "00:01.0", yes=True,
                sysfs_root=self.root, mounts_path=mounts))
        self.assertEqual(self.read_file(self.root, "0000:03:00.0", "remove"), "")
        self.assertEqual(self.read_file(self.root, "0000:00:01.0", "remove"), "")

    def test_rescan_bus_and_device(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(sp.rescan_bus(yes=True, sysfs_root=self.root))
            self.assertTrue(sp.rescan_device("00:01.0", yes=True, sysfs_root=self.root))
        self.assertEqual(self.read_file(self.pci_root, "rescan"), "1")
        self.assertEqual(self.read_file(self.root, "0000:00:01.0", "rescan"), "1")

    def test_bind_driver_and_name_validation(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertTrue(sp.bind_driver("03:00.0", "nvme", yes=True, sysfs_root=self.root))
            self.assertFalse(sp.bind_driver("03:00.0", "../evil", yes=True, sysfs_root=self.root))
            self.assertFalse(sp.bind_driver("03:00.0", "nosuchdriver", yes=True, sysfs_root=self.root))
        self.assertEqual(
            self.read_file(self.pci_root, "drivers", "nvme", "bind"), "0000:03:00.0"
        )


class TestRobustness2(unittest.TestCase):
    def test_random_config_bytes_never_crash(self):
        for seed in range(20):
            rng = random.Random(seed)
            cfg = bytes(rng.randrange(256) for _ in range(4096))
            decoded = sp.decode_config(cfg, "03:00.0")
            json.dumps(decoded)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                sp.print_capabilities(decoded["capabilities"])
                sp.print_extended_capabilities(decoded["extended_capabilities"])
                sp.print_summary(decoded)

    def test_truncated_64_byte_config(self):
        decoded = sp.decode_config(make_cfg()[:64], "03:00.0")
        self.assertEqual(decoded["capabilities"], [])
        self.assertEqual(decoded["config_size"], 64)
        self.assertTrue(decoded["warnings"])

    def test_vendor_ffff_warning(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<H", cfg, 0x00, 0xFFFF)
        decoded = sp.decode_config(bytes(cfg), "03:00.0")
        self.assertTrue(any("0xFFFF" in w for w in decoded["warnings"]))

    def test_ext_cap_all_ones_terminates(self):
        cfg = bytearray(make_cfg())
        struct.pack_into("<I", cfg, 0x100, 0xFFFFFFFF)
        self.assertEqual(sp.walk_extended_capabilities(bytes(cfg)), [])
        self.assertEqual(sp.decode_extended_capabilities(bytes(cfg)), [])

    def test_hexdump_format(self):
        text = sp.format_hexdump(bytes(range(32)))
        lines = text.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("0000:"))
        self.assertIn("|", lines[0])


class TestCliNewModes(unittest.TestCase):
    def run_main_capture(self, argv):
        out = io.StringIO()
        with patch.object(sp.sys, "argv", ["simplePCI.py"] + argv), contextlib.redirect_stdout(
            out
        ), contextlib.redirect_stderr(io.StringIO()):
            code = sp.main()
        return code, out.getvalue()

    def test_topology_json_and_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fake_sysfs(tmp)
            code, text = self.run_main_capture(["--topology", "--sysfs-root", root, "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(text)["device_count"], 3)
            code, text = self.run_main_capture(["--topology", "--sysfs-root", root])
            self.assertEqual(code, 0)
            self.assertIn("0000:03:00.0", text)
            code, text = self.run_main_capture(
                ["--topology", "-s", "00:01.0", "--sysfs-root", root]
            )
            self.assertTrue(text.startswith("0000:00:01.0"))

    def test_snapshot_and_diff_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fake_sysfs(tmp)
            snap_path = os.path.join(tmp, "snap.json")
            code, _text = self.run_main_capture(
                ["-s", "03:00.0", "--snapshot", snap_path, "--sysfs-root", root]
            )
            self.assertEqual(code, 0)
            snap = sp.load_snapshot(snap_path)
            self.assertEqual(snap["bdf"], "0000:03:00.0")
            # Diff snapshot against itself: no changes.
            code, text = self.run_main_capture(["--diff", snap_path, snap_path])
            self.assertEqual(code, 0)
            self.assertIn("No changes", text)
            # Diff against a modified snapshot.
            cfg = bytearray(make_rich_cfg())
            struct.pack_into("<H", cfg, 0x50 + 0x12, 4 | (16 << 4) | (1 << 13))
            other = sp.make_snapshot("03:00.0", cfg=bytes(cfg), include_system=False)
            other_path = os.path.join(tmp, "other.json")
            sp.save_snapshot(other, other_path)
            code, text = self.run_main_capture(["--diff", snap_path, other_path, "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(text)["has_changes"])
            # One-file diff against the live (fake) device.
            code, text = self.run_main_capture(
                ["--diff", other_path, "-s", "03:00.0", "--sysfs-root", root]
            )
            self.assertEqual(code, 0)
            self.assertIn("change(s)", text)

    def test_watch_cli(self):
        cfg = bytearray(make_rich_cfg())
        struct.pack_into("<H", cfg, 0x50 + 0x12, 4 | (16 << 4) | (1 << 13))
        with patch.object(
            sp, "read_config", side_effect=[make_rich_cfg(), bytes(cfg)]
        ), patch.object(sp, "time", FakeTime()):
            code, text = self.run_main_capture(
                ["-s", "03:00.0", "--watch", "--count", "2", "--interval", "0"]
            )
        self.assertEqual(code, 0)
        self.assertIn("baseline", text)
        self.assertIn("changed", text)

    def test_summary_and_hexdump_cli(self):
        with patch.object(sp, "read_config", return_value=make_rich_cfg()):
            code, text = self.run_main_capture(["-s", "03:00.0", "--summary"])
            self.assertEqual(code, 0)
            self.assertIn("Link speed downgraded", text)
            self.assertIn("AER", text)
            code, text = self.run_main_capture(["-s", "03:00.0", "--hexdump"])
            self.assertEqual(code, 0)
            self.assertIn("0000:", text)
            code, text = self.run_main_capture(["-s", "03:00.0", "--json", "--hexdump"])
            self.assertIn("hexdump", json.loads(text))

    def test_dump_includes_system_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fake_sysfs(tmp)
            code, text = self.run_main_capture(["-s", "03:00.0", "--sysfs-root", root])
            self.assertEqual(code, 0)
            self.assertIn("Driver: nvme", text)
            self.assertIn("size 64 KiB", text)
            self.assertIn("Samsung Electronics", text)
            code, text = self.run_main_capture(
                ["-s", "03:00.0", "--sysfs-root", root, "--json"]
            )
            parsed = json.loads(text)
            self.assertEqual(parsed["system"]["driver"], "nvme")
            self.assertEqual(parsed["device"]["vendor_name"], "Samsung Electronics")
            self.assertIn("summary", parsed)

    def test_cli_guardrails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_fake_sysfs(tmp)
            code, _text = self.run_main_capture(
                ["-s", "00:00.0", "--remove", "--yes", "--force", "--sysfs-root", root]
            )
            self.assertEqual(code, 1)  # host bridge refused
            code, _text = self.run_main_capture(
                ["-s", "03:00.0", "--unbind-driver", "--yes", "--sysfs-root", root]
            )
            self.assertEqual(code, 0)
            code, _text = self.run_main_capture(["--rescan", "--yes", "--sysfs-root", root])
            self.assertEqual(code, 0)

    def test_cli_argument_errors(self):
        for argv in (
            ["-s", "03:00.0", "--json", "--remove"],
            ["-s", "03:00.0", "--json", "--rescan"],
            ["--summary"],  # missing -s
            ["--topology", "-s", "zz:00.0"],
            ["-s", "03:00.0", "--watch", "--interval", "-1"],
        ):
            with self.assertRaises(SystemExit) as ctx:
                self.run_main_capture(argv)
            self.assertEqual(ctx.exception.code, 2)


class TestRefinements(unittest.TestCase):
    def test_link_status_2_32gts_bits(self):
        cfg = bytearray(make_rich_cfg())
        struct.pack_into(
            "<H", cfg, 0x50 + 0x32, (1 << 11) | (1 << 12) | (1 << 15)
        )
        caps = sp.decode_capabilities(bytes(cfg))
        fields = next(c for c in caps if c["id"] == 0x10)["fields"]
        ls2 = fields["link_status_2"]
        self.assertTrue(ls2["equalization_32gts_complete"])
        self.assertTrue(ls2["equalization_32gts_phase_1_successful"])
        self.assertTrue(ls2["link_equalization_request_32gts"])
        self.assertFalse(ls2["equalization_32gts_phase_3_successful"])

    def test_msi_extended_message_data_is_32bit(self):
        fields = std_fields(make_std_caps_cfg(), 0x05)
        self.assertEqual(fields["message_data"]["value"], 0x1234)
        self.assertEqual(fields["message_data"]["data"], 0x1234)
        self.assertEqual(fields["message_data"]["extended_data"], 0)

    def test_vf_bar_64bit_pairing(self):
        fields = ext_fields(make_rich_cfg(), 0x0010)
        vf_bars = fields["vf_bars"]
        self.assertEqual(vf_bars[0]["kind"], "Mem64 Prefetch")
        self.assertEqual(vf_bars[0]["value"], 0xFE000000)
        self.assertEqual(vf_bars[0]["raw_low"], 0xFE00000C)
        self.assertEqual([b["index"] for b in vf_bars], [0, 2, 3, 4, 5])

    def test_parity_mismatch_in_summary(self):
        decoded = sp.decode_config(make_ext_caps_cfg(), "03:00.0")
        self.assertIn("parity_mismatches", decoded["summary"])
        self.assertTrue(
            any("parity" in w for w in decoded["summary"]["warnings"])
        )


if __name__ == "__main__":
    unittest.main()
