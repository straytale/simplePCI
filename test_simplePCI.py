"""Unit tests for simplePCI using fake config bytes and mocked sysfs access.

Run with: python3 -m unittest -v test_simplePCI
No real PCI hardware is touched: all sysfs reads/writes are mocked.
"""

import contextlib
import io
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


if __name__ == "__main__":
    unittest.main()
