#!/usr/bin/env python3
"""simplePCI - PCI/PCIe Configuration Space 解析與操作工具。

透過 Linux sysfs (/sys/bus/pci/devices/<BDF>/config) 讀取 PCI/PCIe
Configuration Space，印出 Type 0 / Type 1 Header 與標準 / Extended
Capabilities List，並提供 Link Disable、Hot Reset (Secondary Bus Reset)
與 Function Level Reset (FLR) 等操作。零相依，僅使用 Python 標準庫。

暫存器 offset 與 bit 定義依 PCI Local Bus Specification 與
PCI Express Base Specification。
"""

import argparse
import os
import re
import struct
import sys
import time
from typing import Optional

# ---------------- named constants (PCI / PCIe spec) ----------------
PCI_VENDOR_ID_OFF = 0x00
PCI_COMMAND_OFF = 0x04
PCI_HEADER_TYPE_OFF = 0x0E
PCI_CAP_PTR_OFF = 0x34
PCI_STATUS_CAP_LIST = 0x0010  # Status register bit 4: Capabilities List present
PCI_HEADER_TYPE_NORMAL = 0x00  # Type 0 (endpoint)
PCI_HEADER_TYPE_BRIDGE = 0x01  # Type 1 (PCI-to-PCI bridge)
PCI_CONFIG_SIZE_STD = 256
PCI_CONFIG_SIZE_EXT = 4096
PCI_EXT_CAP_START = 0x100

PCIE_CAP_ID = 0x10
PCIE_CAP_REG_OFF = 0x02  # PCI Express Capabilities Register (16-bit)
PCIE_DEV_CAP_OFF = 0x04  # Device Capabilities Register
PCIE_DEV_CAP_FLR = 1 << 28  # Device Capabilities bit 28: FLR Capability
PCIE_LINK_CAP_OFF = 0x0C  # Link Capabilities Register
PCIE_LINK_CTL_OFF = 0x10  # Link Control Register (16-bit)
PCIE_LINK_STATUS_OFF = 0x12  # Link Status Register (16-bit)
PCIE_LINK_CTL_DISABLE = 1 << 4  # Link Control bit 4: Link Disable
PCIE_LINK_STATUS_DLL_ACTIVE = 1 << 13  # Link Status bit 13: Data Link Layer Link Active
PCIE_DEV_CAP2_OFF = 0x24  # Device Capabilities 2 Register (FLR bit is NOT here)
PCIE_DEV_CTL2_OFF = 0x28  # Device Control 2 Register (16-bit)
PCIE_DEV_CTL2_FLR = 1 << 15  # Device Control 2 bit 15: Initiate FLR
PCIE_PORT_ROOT = 0x4  # Device/Port Type: Root Port
PCIE_PORT_DOWNSTREAM = 0x6  # Device/Port Type: Downstream Port of Switch

BRIDGE_CONTROL_OFF = 0x3E  # Type 1 Bridge Control Register
BRIDGE_CTL_SBR = 1 << 6  # Bridge Control bit 6: Secondary Bus Reset

# Standard Capability IDs (PCI/PCIe standard capability space, 8-bit ID).
# Extended Capability IDs live in a separate 16-bit ID space at offset
# 0x100 and above; see PCIE_EXT_CAP_NAMES. Do not mix the two tables.
PCI_CAP_NAMES = {
    0x01: "Power Management",
    0x02: "AGP",
    0x03: "VPD (Vital Product Data)",
    0x04: "Slot Identification",
    0x05: "MSI (Message Signaled Interrupts)",
    0x06: "CompactPCI Hot Swap",
    0x07: "PCI-X",
    0x08: "HyperTransport",
    0x09: "Vendor Specific",
    0x0A: "Debug Port",
    0x0B: "CompactPCI Central Resource Control",
    0x0C: "PCI Hot-Plug",
    0x0D: "PCI Bridge Subsystem Vendor ID",
    0x0E: "AGP 8x",
    0x0F: "Secure Device",
    0x10: "PCI Express",
    0x11: "MSI-X",
    0x12: "SATA Data/Index Configuration",
    0x13: "PCI Advanced Features (AF)",
    0x14: "Enhanced Allocation (EA)",
    0x15: "Flattening Portal Bridge (FPB)",
}

# PCIe Extended Capability IDs (16-bit ID, capability space from 0x100).
# Covers common IDs from the PCIe Base Specification; IDs not listed
# here are shown as Unknown.
PCIE_EXT_CAP_NAMES = {
    0x0001: "Advanced Error Reporting (AER)",
    0x0002: "Virtual Channel (VC)",
    0x0003: "Device Serial Number (DSN)",
    0x0004: "Power Budgeting",
    0x0005: "Root Complex Link Declaration",
    0x0006: "Root Complex Internal Link Control",
    0x0007: "Root Complex Event Collector Endpoint Association",
    0x0008: "Multi-Function Virtual Channel (MFVC)",
    0x0009: "Virtual Channel 2 (VC2)",
    0x000A: "Root Complex Register Block (RCRB)",
    0x000B: "Vendor-Specific Extended Capability",
    0x000C: "Configuration Access Correlation (CAC)",
    0x000D: "Access Control Services (ACS)",
    0x000E: "Alternative Routing-ID Interpretation (ARI)",
    0x000F: "Address Translation Services (ATS)",
    0x0010: "Single Root I/O Virtualization (SR-IOV)",
    0x0011: "Multi-Root I/O Virtualization (MR-IOV)",
    0x0012: "Multicast",
    0x0013: "Page Request Interface (PRI)",
    0x0015: "Resizable BAR",
    0x0016: "Dynamic Power Allocation (DPA)",
    0x0017: "TPH Requester",
    0x0018: "Latency Tolerance Reporting (LTR)",
    0x0019: "Secondary PCI Express",
    0x001A: "Protocol Multiplexing (PMUX)",
    0x001B: "Process Address Space ID (PASID)",
    0x001C: "LN Requester (LNR)",
    0x001D: "Designated Vendor-Specific Extended Capability (DVSEC)",
    0x001E: "L1 PM Substates",
    0x001F: "Precision Time Measurement (PTM)",
    0x0020: "M-PCIe",
    0x0021: "FRS Queueing",
    0x0022: "Readiness Time Reporting",
    0x002E: "Data Object Exchange (DOE)",
    0x0030: "Integrity and Data Encryption (IDE)",
}

# PCI Base Class names (Class Code bits 31:24).
PCI_CLASS_NAMES = {
    0x00: "Unclassified",
    0x01: "Mass Storage",
    0x02: "Network",
    0x03: "Display",
    0x04: "Multimedia",
    0x05: "Memory",
    0x06: "Bridge",
    0x07: "Communication",
    0x08: "System Peripheral",
    0x09: "Input",
    0x0A: "Docking Station",
    0x0B: "Processor",
    0x0C: "Serial Bus",
    0x0D: "Wireless",
    0x0E: "Intelligent I/O",
    0x0F: "Satellite Communication",
    0x10: "Encryption",
    0x11: "Signal Processing",
    0x12: "Processing Accelerator",
    0x13: "Non-Essential Instrumentation",
    0xFF: "Unassigned",
}

# Bus is 8 bits (00-FF), device/slot is 5 bits (00-1F), function is 3 bits (0-7).
BDF_RE = re.compile(r"^(?:([0-9a-fA-F]{4}):)?([0-9a-fA-F]{2}):([01][0-9a-fA-F])\.([0-7])$")


# ---------------- sysfs helpers ----------------
def normalize_bdf(bdf: str) -> str:
    """Validate a BDF string and return canonical dddd:bb:ss.f form."""
    match = BDF_RE.match(bdf.strip())
    if not match:
        raise ValueError(f"Invalid BDF '{bdf}' (expected [DDDD:]BB:SS.F, e.g. 03:00.0)")
    domain = (match.group(1) or "0000").lower()
    return f"{domain}:{match.group(2).lower()}:{match.group(3).lower()}.{match.group(4)}"


def bdf_to_sysfs(bdf: str) -> str:
    return f"/sys/bus/pci/devices/{normalize_bdf(bdf)}/config"


def read_config(bdf: str, size: int = PCI_CONFIG_SIZE_EXT) -> bytes:
    """Read up to ``size`` bytes of config space from sysfs.

    Raises FileNotFoundError / PermissionError / ValueError on failure;
    callers decide how to report and exit.
    """
    path = bdf_to_sysfs(bdf)
    try:
        with open(path, "rb") as f:
            data = f.read(size)
    except FileNotFoundError:
        raise FileNotFoundError(f"Device {normalize_bdf(bdf)} not found ({path})") from None
    except PermissionError:
        raise PermissionError(f"Permission denied reading {path}; try sudo") from None
    if len(data) < 64:
        raise ValueError(f"Config space too short for {normalize_bdf(bdf)}: got {len(data)} bytes")
    return data


def _validate_access(offset: int, size: int, value: Optional[int] = None):
    """Validate offset alignment/range and value range for a config access."""
    if size not in (1, 2, 4):
        raise ValueError(f"Unsupported access size {size} (expected 1, 2, or 4)")
    if offset < 0 or offset + size > PCI_CONFIG_SIZE_EXT:
        raise ValueError(f"Offset {offset:#x} with size {size} is outside config space (0x000-0xFFF)")
    if size > 1 and offset % size != 0:
        raise ValueError(f"Offset 0x{offset:X} is not aligned to a {size}-byte access")
    if value is not None and not 0 <= value < (1 << (size * 8)):
        raise ValueError(f"Value {value:#x} does not fit in {size * 8} bits")


def read_field(bdf: str, offset: int, size: int = 4) -> int:
    """Read a 1/2/4-byte little-endian field from config space."""
    _validate_access(offset, size)
    path = bdf_to_sysfs(bdf)
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(size)
    except FileNotFoundError:
        raise FileNotFoundError(f"Device {normalize_bdf(bdf)} not found ({path})") from None
    except PermissionError:
        raise PermissionError(f"Permission denied reading {path}; try sudo") from None
    if len(data) < size:
        raise ValueError(f"Short read at 0x{offset:X}: got {len(data)} of {size} bytes")
    if size == 1:
        return data[0]
    elif size == 2:
        return struct.unpack("<H", data)[0]
    else:
        return struct.unpack("<I", data)[0]


def write_field(bdf: str, offset: int, value: int, size: int = 4) -> int:
    """Write a 1/2/4-byte field, read it back, and return the read-back value.

    A read-back mismatch is reported as a warning: read-only or reserved
    bits legitimately ignore writes, so a mismatch does not by itself
    mean the write failed.
    """
    _validate_access(offset, size, value)
    path = bdf_to_sysfs(bdf)
    fmt = {1: "<B", 2: "<H", 4: "<I"}[size]
    try:
        with open(path, "r+b") as f:
            f.seek(offset)
            f.write(struct.pack(fmt, value))
            f.flush()
            f.seek(offset)
            data = f.read(size)
    except FileNotFoundError:
        raise FileNotFoundError(f"Device {normalize_bdf(bdf)} not found ({path})") from None
    except PermissionError:
        raise PermissionError(f"Permission denied writing {path}; try sudo") from None
    if len(data) < size:
        raise ValueError(f"Short read-back at 0x{offset:X}: got {len(data)} of {size} bytes")
    val = struct.unpack(fmt, data)[0]
    print(f"Wrote 0x{value:0{size * 2}X} to {normalize_bdf(bdf)} @ 0x{offset:02X}")
    print(f"Read  0x{val:0{size * 2}X} from {normalize_bdf(bdf)} @ 0x{offset:02X}")
    if val != value:
        print(
            f"Warning: read-back 0x{val:0{size * 2}X} differs from written "
            f"0x{value:0{size * 2}X}; read-only/reserved bits may have ignored the write",
            file=sys.stderr,
        )
    return val


# ---------------- capability walk ----------------
def walk_capabilities(cfg: bytes):
    """Walk the standard Capabilities List; return [(offset, cap_id, next)]."""
    if len(cfg) < PCI_CAP_PTR_OFF + 1:
        return []
    _, status = struct.unpack_from("<HH", cfg, PCI_COMMAND_OFF)
    if not (status & PCI_STATUS_CAP_LIST):  # no Capabilities List
        return []

    cap_ptr = cfg[PCI_CAP_PTR_OFF] & 0xFC  # low 2 bits are reserved
    caps = []
    visited = set()

    while cap_ptr:
        if cap_ptr < 0x40 or cap_ptr + 1 >= len(cfg):
            break
        if cap_ptr in visited:  # avoid loops
            break
        visited.add(cap_ptr)

        cap_id = cfg[cap_ptr]
        next_ptr = cfg[cap_ptr + 1] & 0xFC
        caps.append((cap_ptr, cap_id, next_ptr))
        cap_ptr = next_ptr
    return caps


def walk_extended_capabilities(cfg: bytes):
    """Walk PCIe Extended Capabilities from 0x100.

    Returns [(offset, cap_id, next_offset, version)]. Each extended
    capability header is a dword: bits 15:0 ID, 19:16 version,
    31:20 next capability offset (0 ends the list).
    """
    caps = []
    if len(cfg) <= PCI_EXT_CAP_START:
        return caps

    offset = PCI_EXT_CAP_START
    visited = set()
    while offset:
        if offset < PCI_EXT_CAP_START or offset + 4 > len(cfg):
            break
        if offset in visited:  # avoid loops
            break
        visited.add(offset)

        header, = struct.unpack_from("<I", cfg, offset)
        cap_id = header & 0xFFFF
        if cap_id == 0x0000:  # no extended capabilities
            break
        version = (header >> 16) & 0xF
        next_off = (header >> 20) & 0xFFF
        caps.append((offset, cap_id, next_off, version))
        if next_off == 0:
            break
        offset = next_off & ~0x3  # next offset is dword-aligned
    return caps


def find_pcie_cap_from_cfg(cfg: bytes) -> Optional[int]:
    """Return the PCI Express Capability offset in a config snapshot, or None."""
    for ofs, capid, _nxt in walk_capabilities(cfg):
        if capid == PCIE_CAP_ID:  # PCI Express Capability
            return ofs
    return None


def find_pcie_cap(bdf: str) -> Optional[int]:
    cfg = read_config(bdf, PCI_CONFIG_SIZE_STD)
    return find_pcie_cap_from_cfg(cfg)


# ---------------- safety helpers ----------------
def confirm_action(description: str, yes: bool) -> bool:
    """Ask for confirmation before a dangerous operation (unless --yes)."""
    if yes:
        return True
    try:
        answer = input(f"{description}\nProceed? [y/N] ").strip().lower()
    except EOFError:
        print("Aborted (no confirmation).", file=sys.stderr)
        return False
    if answer in ("y", "yes"):
        return True
    print("Aborted by user.")
    return False


def warn_if_not_root(action: str):
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(
            f"Warning: {action} usually requires root privileges; if it fails, retry with sudo.",
            file=sys.stderr,
        )


# ---------------- special ops ----------------
def link_disable(bdf: str, yes: bool = False) -> bool:
    """Set Link Disable on a Root Port / Downstream Port. Return True on success."""
    bdf = normalize_bdf(bdf)
    cap_off = find_pcie_cap(bdf)
    if cap_off is None:
        print(f"{bdf}: PCIe capability not found")
        return False

    # Link Disable is only defined for Root Ports and Downstream Ports;
    # check the Device/Port Type instead of guessing from Link Capabilities.
    pcie_cap_reg = read_field(bdf, cap_off + PCIE_CAP_REG_OFF, 2)
    port_type = (pcie_cap_reg >> 4) & 0xF
    if port_type not in (PCIE_PORT_ROOT, PCIE_PORT_DOWNSTREAM):
        print(
            f"{bdf}: Link Disable only supported on Root Port / Downstream Port "
            f"(port_type={port_type})"
        )
        return False

    warn_if_not_root("Link Disable")
    if not confirm_action(
        f"Disable PCIe link on {bdf} (Link Control bit 4)? "
        "The downstream device will become unreachable until the link is "
        "re-enabled or the system reboots.",
        yes,
    ):
        return False

    linkctl_off = cap_off + PCIE_LINK_CTL_OFF
    val = read_field(bdf, linkctl_off, 2)
    write_field(bdf, linkctl_off, val | PCIE_LINK_CTL_DISABLE, 2)  # read-modify-write

    # Poll Link Status until the Data Link Layer reports the link inactive.
    deadline = time.monotonic() + 1.0
    link_down = False
    while time.monotonic() < deadline:
        status = read_field(bdf, cap_off + PCIE_LINK_STATUS_OFF, 2)
        if not (status & PCIE_LINK_STATUS_DLL_ACTIVE):
            link_down = True
            break
        time.sleep(0.01)

    ctl = read_field(bdf, linkctl_off, 2)
    if ctl & PCIE_LINK_CTL_DISABLE:
        print(f"{bdf}: Link disable bit set")
        if link_down:
            print(f"{bdf}: Data Link Layer link inactive (link down)")
            return True
        print(f"{bdf}: Warning: link still active after timeout", file=sys.stderr)
        return False
    print(f"{bdf}: Link disable not supported (bit4 ignored)")
    return False


def hot_reset(bdf: str, yes: bool = False) -> bool:
    """Trigger Secondary Bus Reset on a PCI-to-PCI bridge. Return True on success."""
    bdf = normalize_bdf(bdf)
    header_type = read_field(bdf, PCI_HEADER_TYPE_OFF, 1) & 0x7F
    if header_type != PCI_HEADER_TYPE_BRIDGE:
        print(
            f"{bdf}: Not a PCI-to-PCI bridge (header_type={header_type}), "
            "hot reset not supported. Specify the upstream bridge BDF "
            "instead of the endpoint."
        )
        return False

    warn_if_not_root("Hot Reset")
    if not confirm_action(
        f"Trigger Secondary Bus Reset on bridge {bdf}? "
        "All downstream devices will be reset; ensure drivers are prepared.",
        yes,
    ):
        return False

    val = read_field(bdf, BRIDGE_CONTROL_OFF, 2)
    write_field(bdf, BRIDGE_CONTROL_OFF, val | BRIDGE_CTL_SBR, 2)  # assert reset
    print(f"{bdf}: Hot reset asserted")

    time.sleep(1)

    # Re-read before de-asserting: other Bridge Control bits may have
    # changed while reset was asserted; never write back a stale value.
    val = read_field(bdf, BRIDGE_CONTROL_OFF, 2)
    write_field(bdf, BRIDGE_CONTROL_OFF, val & ~BRIDGE_CTL_SBR, 2)  # de-assert reset
    print(f"{bdf}: Hot reset de-asserted")

    time.sleep(1)  # allow link retrain / downstream devices to become ready
    print(f"{bdf}: Hot reset complete (verify downstream devices with lspci)")
    return True


def flr(bdf: str, yes: bool = False) -> bool:
    """Trigger Function Level Reset. Return True on success."""
    bdf = normalize_bdf(bdf)
    cap_off = find_pcie_cap(bdf)
    if cap_off is None:
        print(f"{bdf}: PCIe capability not found")
        return False

    # FLR support is Device Capabilities (cap+0x04) bit 28.
    devcap = read_field(bdf, cap_off + PCIE_DEV_CAP_OFF, 4)
    if not (devcap & PCIE_DEV_CAP_FLR):
        print(f"{bdf}: FLR not supported (DevCap[28]=0)")
        return False

    warn_if_not_root("Function Level Reset")
    if not confirm_action(
        f"Trigger Function Level Reset on {bdf}? "
        "Ensure the driver is unbound or prepared for reset.",
        yes,
    ):
        return False

    # Read-modify-write Device Control 2: set only the Initiate FLR bit
    # (bit 15) and preserve Completion Timeout, ARI Forwarding, AtomicOp,
    # LTR, OBFF, and all other bits.
    devctl2_off = cap_off + PCIE_DEV_CTL2_OFF
    val = read_field(bdf, devctl2_off, 2)
    write_field(bdf, devctl2_off, val | PCIE_DEV_CTL2_FLR, 2)

    time.sleep(0.1)  # spec: wait at least 100 ms before accessing the function

    # Poll until the function answers config reads again (Vendor ID valid).
    deadline = time.monotonic() + 1.0
    ready = False
    while time.monotonic() < deadline:
        try:
            vendor = read_field(bdf, PCI_VENDOR_ID_OFF, 2)
        except (OSError, ValueError, struct.error):
            time.sleep(0.01)
            continue
        if vendor not in (0x0000, 0xFFFF):
            ready = True
            break
        time.sleep(0.01)

    if ready:
        print(f"{bdf}: Function Level Reset triggered successfully")
        return True
    print(f"{bdf}: FLR may not have completed (device not ready after timeout)", file=sys.stderr)
    return False


def _parse_int(text: str) -> int:
    """Parse an integer: 0x.. hex (or 0o/0b) via base 0, else plain decimal.

    Plain decimal with leading zeros (e.g. "010") is accepted as decimal 10;
    int(x, 0) alone would reject it as an invalid octal-style literal.
    """
    stripped = text.strip()
    try:
        return int(stripped, 0)
    except ValueError:
        return int(stripped, 10)  # raises ValueError if not decimal either


def do_write(bdf: str, offset_str: str, data_str: str, width: int, yes: bool = False) -> bool:
    """Implement -w: parse, validate, show target, confirm, write, read back."""
    try:
        offset = _parse_int(offset_str)
        data = _parse_int(data_str)
    except ValueError:
        print(
            f"Error: OFFSET and DATA must be integers (decimal or 0x...), "
            f"got OFFSET={offset_str!r} DATA={data_str!r}",
            file=sys.stderr,
        )
        return False
    try:
        _validate_access(offset, width, data)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return False

    bdf = normalize_bdf(bdf)
    try:
        old = read_field(bdf, offset, width)
    except (OSError, ValueError) as exc:
        print(f"Error: cannot read current value: {exc}", file=sys.stderr)
        return False

    print(
        f"About to write 0x{data:0{width * 2}X} ({width * 8}-bit) to {bdf} "
        f"config offset 0x{offset:02X} (current value 0x{old:0{width * 2}X})"
    )
    warn_if_not_root("Config write")
    if not confirm_action(
        "Writing PCI config space can make the device or system unstable. "
        "Back up the current value first.",
        yes,
    ):
        return False
    write_field(bdf, offset, data, width)
    return True


# ---------------------------------------------
def field(ofs, bits, name, attr, val, width=8):
    print(f"0x{ofs:02X}  {bits:<7} {name:<30} {attr:<7} 0x{val:0{width}X}")


def print_table_header(title):
    print(f"\n{title}")
    print("Offset  Bits    Name                          Attr     Value")
    print("-" * 63)


def decode_bar(bar: int) -> str:
    """Short decode of a BAR value: IO vs Memory, 32/64-bit, prefetchable."""
    if bar & 0x1:
        return "IO"
    mem_type = (bar >> 1) & 0x3
    if mem_type == 0x2:
        kind = "Mem64"
    else:
        kind = "Mem32"
    if bar & 0x8:
        kind += " Prefetch"
    return kind


def class_name(classcode: int, subclass: int, prog_if: int) -> str:
    combined = (classcode << 16) | (subclass << 8) | prog_if
    if combined == 0x010802:
        return "Mass Storage / NVM / NVMe"
    return PCI_CLASS_NAMES.get(classcode, f"Unknown class 0x{classcode:02X}")


def print_header(cfg: bytes):
    """Print the PCI header, branching on Header Type (Type 0 vs Type 1)."""
    if len(cfg) < 64:
        raise ValueError(f"Config space too short to decode header: got {len(cfg)} bytes")
    print_table_header("<PCI header>")
    vendor, device = struct.unpack_from("<HH", cfg, 0x00)
    field(0x00, "15:0", "Vendor ID", "RO", vendor, 4)
    field(0x02, "15:0", "Device ID", "RO", device, 4)

    command, status = struct.unpack_from("<HH", cfg, 0x04)
    field(0x04, "15:0", "Command", "RW", command, 4)
    field(0x06, "15:0", "Status", "RO/RC", status, 4)

    rev, prog_if, subclass, classcode = struct.unpack_from("<BBBB", cfg, 0x08)
    field(0x08, "7:0", "Revision ID", "RO", rev, 2)
    field(0x09, "7:0", "Prog IF", "RO", prog_if, 2)
    field(0x0A, "7:0", "Subclass", "RO", subclass, 2)
    field(0x0B, "7:0", "Class Code", "RO", classcode, 2)
    combined_class = (classcode << 16) | (subclass << 8) | prog_if
    print(f"Class: 0x{combined_class:06X} ({class_name(classcode, subclass, prog_if)})")

    cacheline, latency, header_type, bist = struct.unpack_from("<BBBB", cfg, 0x0C)
    field(0x0C, "7:0", "Cache Line Size", "RW", cacheline, 2)
    field(0x0D, "7:0", "Latency Timer", "RW", latency, 2)
    field(0x0E, "7:0", "Header Type", "RO", header_type, 2)
    field(0x0F, "7:0", "BIST", "RO/WO", bist, 2)

    htype = header_type & 0x7F
    if htype == PCI_HEADER_TYPE_NORMAL:
        for i in range(6):
            bar, = struct.unpack_from("<I", cfg, 0x10 + i * 4)
            field(0x10 + i * 4, "31:0", f"BAR{i} ({decode_bar(bar)})", "RW", bar, 8)

        cardbus, = struct.unpack_from("<I", cfg, 0x28)
        field(0x28, "31:0", "CardBus CIS Ptr", "RO", cardbus, 8)

        subsys_vendor, subsys_id = struct.unpack_from("<HH", cfg, 0x2C)
        field(0x2C, "15:0", "Subsystem Vendor ID", "RO", subsys_vendor, 4)
        field(0x2E, "15:0", "Subsystem ID", "RO", subsys_id, 4)

        exp_rom, = struct.unpack_from("<I", cfg, 0x30)
        field(0x30, "31:0", "Expansion ROM BAR", "RW", exp_rom, 8)

        cap_ptr = cfg[0x34]
        field(0x34, "7:0", "Capabilities Ptr", "RO", cap_ptr, 2)

        intr_line, intr_pin, min_gnt, max_lat = struct.unpack_from("<BBBB", cfg, 0x3C)
        field(0x3C, "7:0", "Interrupt Line", "RW", intr_line, 2)
        field(0x3D, "7:0", "Interrupt Pin", "RO", intr_pin, 2)
        field(0x3E, "7:0", "Min_Gnt", "RO", min_gnt, 2)
        field(0x3F, "7:0", "Max_Lat", "RO", max_lat, 2)
    elif htype == PCI_HEADER_TYPE_BRIDGE:
        for i in range(2):
            bar, = struct.unpack_from("<I", cfg, 0x10 + i * 4)
            field(0x10 + i * 4, "31:0", f"BAR{i} ({decode_bar(bar)})", "RW", bar, 8)

        primary, secondary, subordinate, sec_latency = struct.unpack_from("<BBBB", cfg, 0x18)
        field(0x18, "7:0", "Primary Bus", "RW", primary, 2)
        field(0x19, "7:0", "Secondary Bus", "RW", secondary, 2)
        field(0x1A, "7:0", "Subordinate Bus", "RW", subordinate, 2)
        field(0x1B, "7:0", "Secondary Latency Timer", "RW", sec_latency, 2)

        io_base, io_limit, sec_status = struct.unpack_from("<BBH", cfg, 0x1C)
        field(0x1C, "7:0", "IO Base", "RW", io_base, 2)
        field(0x1D, "7:0", "IO Limit", "RW", io_limit, 2)
        field(0x1E, "15:0", "Secondary Status", "RO/RC", sec_status, 4)

        mem_base, mem_limit = struct.unpack_from("<HH", cfg, 0x20)
        field(0x20, "15:0", "Memory Base", "RW", mem_base, 4)
        field(0x22, "15:0", "Memory Limit", "RW", mem_limit, 4)

        pref_base, pref_limit = struct.unpack_from("<HH", cfg, 0x24)
        field(0x24, "15:0", "Prefetchable Memory Base", "RW", pref_base, 4)
        field(0x26, "15:0", "Prefetchable Memory Limit", "RW", pref_limit, 4)

        pref_base_upper, = struct.unpack_from("<I", cfg, 0x28)
        field(0x28, "31:0", "Prefetchable Base Upper", "RW", pref_base_upper, 8)
        pref_limit_upper, = struct.unpack_from("<I", cfg, 0x2C)
        field(0x2C, "31:0", "Prefetchable Limit Upper", "RW", pref_limit_upper, 8)

        io_base_upper, io_limit_upper = struct.unpack_from("<HH", cfg, 0x30)
        field(0x30, "15:0", "IO Base Upper", "RW", io_base_upper, 4)
        field(0x32, "15:0", "IO Limit Upper", "RW", io_limit_upper, 4)

        cap_ptr = cfg[0x34]
        field(0x34, "7:0", "Capabilities Ptr", "RO", cap_ptr, 2)

        exp_rom, = struct.unpack_from("<I", cfg, 0x38)
        field(0x38, "31:0", "Expansion ROM BAR", "RW", exp_rom, 8)

        intr_line, intr_pin, bridge_ctl = struct.unpack_from("<BBH", cfg, 0x3C)
        field(0x3C, "7:0", "Interrupt Line", "RW", intr_line, 2)
        field(0x3D, "7:0", "Interrupt Pin", "RO", intr_pin, 2)
        field(0x3E, "15:0", "Bridge Control", "RW", bridge_ctl, 4)
    else:
        print(f"Unsupported Header Type {htype}: showing raw dwords 0x10-0x3F")
        for ofs in range(0x10, 0x40, 4):
            val, = struct.unpack_from("<I", cfg, ofs)
            field(ofs, "31:0", f"Dword 0x{ofs:02X}", "RO", val, 8)


def print_caps(caps):
    print("\n<Capabilities List>")
    print("Offset  ID   Next  Name")
    print("-" * 41)
    if not caps:
        print("(none)")
        return
    for ofs, capid, nxt in caps:
        name = PCI_CAP_NAMES.get(capid, f"Unknown (0x{capid:02X})")
        print(f"0x{ofs:02X}   0x{capid:02X}  0x{nxt:02X}  {name}")


def print_ext_caps(ext_caps):
    print("\n<Extended Capabilities List>")
    print("Offset  ID      Next   Ver  Name")
    print("-" * 41)
    if not ext_caps:
        print("(none - extended config not available or no extended capabilities)")
        return
    for ofs, capid, nxt, ver in ext_caps:
        name = PCIE_EXT_CAP_NAMES.get(capid, f"Unknown (0x{capid:04X})")
        print(f"0x{ofs:03X}   0x{capid:04X}  0x{nxt:03X}  v{ver}   {name}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simple PCI info dumper and config-space tool (Linux sysfs)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("-s", metavar="B:D.F", required=True, help="Select PCI device by BDF")
    parser.add_argument(
        "-v",
        action="store_true",
        help="Verbose: dump header + capabilities (default when no other action is given)",
    )
    parser.add_argument(
        "-w",
        nargs=2,
        metavar=("OFFSET", "DATA"),
        help="Write DATA to config OFFSET (integers, decimal or 0x...); see --width",
    )
    parser.add_argument(
        "--width",
        type=int,
        choices=[1, 2, 4],
        default=4,
        help="Write width in bytes for -w (default: 4)",
    )
    parser.add_argument(
        "--link-disable",
        action="store_true",
        help="Disable PCIe link (Root Port / Downstream Port only)",
    )
    parser.add_argument(
        "--hot-reset",
        action="store_true",
        help="Trigger Hot Reset / Secondary Bus Reset (bridge BDF only)",
    )
    parser.add_argument("--flr", action="store_true", help="Trigger Function Level Reset")
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip confirmation prompts for write/reset operations (use with care)",
    )
    args = parser.parse_args()

    try:
        bdf = normalize_bdf(args.s)
    except ValueError as exc:
        parser.error(str(exc))
        return 2

    success = True
    try:
        no_action = not (args.v or args.w or args.link_disable or args.hot_reset or args.flr)
        if args.v or no_action:
            cfg = read_config(bdf)
            print_header(cfg)
            print_caps(walk_capabilities(cfg))
            print_ext_caps(walk_extended_capabilities(cfg))

        if args.w:
            if not do_write(bdf, args.w[0], args.w[1], args.width, args.yes):
                success = False

        if args.link_disable:
            if not link_disable(bdf, args.yes):
                success = False

        if args.hot_reset:
            if not hot_reset(bdf, args.yes):
                success = False

        if args.flr:
            if not flr(bdf, args.yes):
                success = False
    except PermissionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, struct.error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
