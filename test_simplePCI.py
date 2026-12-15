"""Unit tests for simplePCI using fake config bytes and mocked sysfs access.

Run with: python3 -m unittest -v test_simplePCI
No real PCI hardware is touched: all sysfs reads/writes are mocked.
"""

import contextlib
import io
import json
import struct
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
            self.assertFalse(sp.link_disable("03:00.0", yes=True))
        mock_write.assert_not_called()

    def test_root_port_disables_and_polls(self):
        cap_off = 0x50
        # Reads in order: cap reg (Root Port), Link Control, Link Status (down), Link Control.
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=[0x0040, 0x0000, 0x0000, 0x0010]
        ), patch.object(sp, "write_field", return_value=0x0010) as mock_write, patch.object(
            sp, "time", FakeTime()
        ):
            self.assertTrue(sp.link_disable("00:01.0", yes=True))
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
            self.assertFalse(sp.link_disable("00:01.0", yes=True))
        self.assertGreaterEqual(fake_time.now, 1.0)

    def test_disable_bit_ignored(self):
        cap_off = 0x50
        # Link Control reads back without bit 4: hardware ignored the write.
        with patch.object(sp, "find_pcie_cap", return_value=cap_off), patch.object(
            sp, "read_field", side_effect=[0x0040, 0x0000, 0x0000, 0x0000]
        ), patch.object(sp, "write_field", return_value=0x0000), patch.object(sp, "time", FakeTime()):
            self.assertFalse(sp.link_disable("00:01.0", yes=True))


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


if __name__ == "__main__":
    unittest.main()
