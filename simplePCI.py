#!/usr/bin/env python3
"""simplePCI - PCI/PCIe Configuration Space 解析與操作工具。

透過 Linux sysfs (/sys/bus/pci/devices/<BDF>/config) 讀取 PCI/PCIe
Configuration Space，印出 Type 0 / Type 1 Header 與標準 / Extended
Capabilities List，並逐項解碼 PCIe Capability 與常用 Extended
Capabilities（AER、ACS、SR-IOV、Resizable BAR、Secondary PCIe、DPC、
L1 PM Substates）的關鍵欄位；解碼結果可輸出為人類可讀文字或
``--json`` 結構化 JSON。另提供 Link Disable、Hot Reset (Secondary
Bus Reset) 與 Function Level Reset (FLR) 等操作。零相依，僅使用
Python 標準庫。

暫存器 offset 與 bit 定義依 PCI Local Bus Specification 與
PCI Express Base Specification。
"""

import argparse
import json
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
PCIE_DEV_CTL_OFF = 0x08  # Device Control Register (16-bit)
PCIE_DEV_STATUS_OFF = 0x0A  # Device Status Register (16-bit)
PCIE_SLOT_CAP_OFF = 0x14  # Slot Capabilities Register (only if Slot Implemented)
PCIE_SLOT_CTL_OFF = 0x18  # Slot Control Register (16-bit)
PCIE_SLOT_STATUS_OFF = 0x1A  # Slot Status Register (16-bit)
PCIE_ROOT_CTL_OFF = 0x1C  # Root Control Register (16-bit, Root Ports only)
PCIE_ROOT_CAP_OFF = 0x1E  # Root Capabilities Register (16-bit, Root Ports only)
PCIE_ROOT_STATUS_OFF = 0x20  # Root Status Register (Root Ports only)
PCIE_DEV_CAP2_OFF = 0x24  # Device Capabilities 2 Register (FLR bit is NOT here)
PCIE_DEV_CTL2_OFF = 0x28  # Device Control 2 Register (16-bit)
PCIE_DEV_CTL2_FLR = 1 << 15  # Device Control 2 bit 15: Initiate FLR
PCIE_LINK_CAP2_OFF = 0x2C  # Link Capabilities 2 Register (Capability Version >= 2)
PCIE_LINK_CTL2_OFF = 0x30  # Link Control 2 Register (16-bit)
PCIE_LINK_STATUS2_OFF = 0x32  # Link Status 2 Register (16-bit)
PCIE_SLOT_CAP2_OFF = 0x34  # Slot Capabilities 2 Register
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
    0x001D: "Downstream Port Containment (DPC)",
    0x001E: "L1 PM Substates",
    0x001F: "Precision Time Measurement (PTM)",
    0x0020: "M-PCIe",
    0x0021: "FRS Queueing",
    0x0022: "Readiness Time Reporting",
    0x0023: "Designated Vendor-Specific Extended Capability (DVSEC)",
    0x0024: "VF Resizable BAR",
    0x0025: "Data Link Feature",
    0x0026: "Physical Layer 16.0 GT/s",
    0x0027: "Lane Margining at the Receiver",
    0x0028: "Hierarchy ID",
    0x0029: "Native PCIe Enclosure Management (NPEM)",
    0x002A: "Physical Layer 32.0 GT/s",
    0x002B: "Alternate Protocol",
    0x002C: "System Firmware Intermediary (SFI)",
    0x002D: "Shadow Functions",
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


# ---------------- decode helpers ----------------
# Decoding is pure: config bytes in, plain dicts out. Text output and
# --json both render the same decoded structure, so the two can never
# disagree about a field value. Every read is bounds-checked; a
# truncated capability yields the fields that fit and omits the rest.
def _u8(cfg: bytes, offset: int) -> Optional[int]:
    if 0 <= offset < len(cfg):
        return cfg[offset]
    return None


def _u16(cfg: bytes, offset: int) -> Optional[int]:
    if 0 <= offset and offset + 2 <= len(cfg):
        return struct.unpack_from("<H", cfg, offset)[0]
    return None


def _u32(cfg: bytes, offset: int) -> Optional[int]:
    if 0 <= offset and offset + 4 <= len(cfg):
        return struct.unpack_from("<I", cfg, offset)[0]
    return None


def _cap_u16(cfg: bytes, cap_offset: int, rel: int, cap_end: int) -> Optional[int]:
    """Read a 16-bit register at cap_offset+rel, bounded by cap_end."""
    if cap_offset + rel + 2 <= cap_end:
        return _u16(cfg, cap_offset + rel)
    return None


def _cap_u32(cfg: bytes, cap_offset: int, rel: int, cap_end: int) -> Optional[int]:
    """Read a 32-bit register at cap_offset+rel, bounded by cap_end."""
    if cap_offset + rel + 4 <= cap_end:
        return _u32(cfg, cap_offset + rel)
    return None


def _bit(value: int, bit: int) -> bool:
    return bool(value & (1 << bit))


def _bits(value: int, hi: int, lo: int) -> int:
    return (value >> lo) & ((1 << (hi - lo + 1)) - 1)


def _reg(value: int, width: int = 4, **fields) -> dict:
    """Decoded-register dict: raw value plus named subfields."""
    reg = {"value": value, "value_hex": f"0x{value:0{width * 2}X}"}
    reg.update(fields)
    return reg


def _format_size(nbytes: int) -> str:
    for unit, thresh in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if nbytes >= thresh and nbytes % thresh == 0:
            return f"{nbytes // thresh} {unit}"
    return f"{nbytes} B"


LINK_SPEED_NAMES = {
    0: "Reserved",
    1: "2.5 GT/s (Gen1)",
    2: "5.0 GT/s (Gen2)",
    3: "8.0 GT/s (Gen3)",
    4: "16.0 GT/s (Gen4)",
    5: "32.0 GT/s (Gen5)",
    6: "64.0 GT/s (Gen6)",
}


def link_speed_name(encoding: int) -> str:
    return LINK_SPEED_NAMES.get(encoding, f"Unknown ({encoding})")


def _payload_bytes(encoding: int) -> int:
    """Max_Payload_Size / Max_Read_Request_Size encoding: 128 << n bytes."""
    return 128 << encoding


ASPM_NAMES = {0: "None", 1: "L0s", 2: "L1", 3: "L0s and L1"}
# Device Capabilities 2, Max End-End TLP Prefixes (bits 23:22): the
# 2-bit encoding is not the count itself; 00b means 4 prefixes.
MAX_END_END_TLP_PREFIXES_DECODE = {0: 4, 1: 1, 2: 2, 3: 3}
# Device Control 2, OBFF Enable (bits 14:13).
OBFF_ENABLE_NAMES = {0: "Disabled", 1: "Message A", 2: "Message B", 3: "WAKE#"}
L0S_EXIT_LATENCY_NAMES = {
    0: "<64 ns", 1: "64-128 ns", 2: "128-256 ns", 3: "256-512 ns",
    4: "512 ns-1 µs", 5: "1-2 µs", 6: "2-4 µs", 7: ">4 µs",
}
L1_EXIT_LATENCY_NAMES = {
    0: "<1 µs", 1: "1-2 µs", 2: "2-4 µs", 3: "4-8 µs",
    4: "8-16 µs", 5: "16-32 µs", 6: "32-64 µs", 7: ">64 µs",
}
PCIE_PORT_TYPE_NAMES = {
    0x0: "PCIe Endpoint",
    0x1: "Legacy PCIe Endpoint",
    0x4: "Root Port",
    0x5: "Upstream Port of PCIe Switch",
    0x6: "Downstream Port of PCIe Switch",
    0x7: "PCIe-to-PCI/PCI-X Bridge",
    0x8: "PCI/PCI-X-to-PCIe Bridge",
    0x9: "Root Complex Integrated Endpoint",
    0xA: "Root Complex Event Collector",
}


# ---------------- PCI Express Capability decode ----------------
def decode_pcie_cap(cfg: bytes, offset: int, cap_end: int) -> dict:
    """Decode PCI Express Capability registers (PCIe Base Spec 7.5.3).

    Slot registers appear only when Slot Implemented is set, Root
    registers only on Root Ports, and the Version 2 register block
    (Device Capabilities 2 onward) only when Capability Version >= 2.
    """
    fields = {}

    cap_reg = _cap_u16(cfg, offset, PCIE_CAP_REG_OFF, cap_end)
    version = 0
    port_type = 0
    slot_implemented = False
    if cap_reg is not None:
        version = _bits(cap_reg, 3, 0)
        port_type = _bits(cap_reg, 7, 4)
        slot_implemented = _bit(cap_reg, 8)
        fields["pcie_capabilities"] = _reg(
            cap_reg, 2,
            capability_version=version,
            device_port_type=port_type,
            device_port_type_name=PCIE_PORT_TYPE_NAMES.get(
                port_type, f"Unknown ({port_type})"
            ),
            slot_implemented=slot_implemented,
            interrupt_message_number=_bits(cap_reg, 13, 9),
        )

    devcap = _cap_u32(cfg, offset, PCIE_DEV_CAP_OFF, cap_end)
    if devcap is not None:
        mps = _bits(devcap, 2, 0)
        fields["device_capabilities"] = _reg(
            devcap, 4,
            max_payload_size_supported=mps,
            max_payload_size_supported_bytes=_payload_bytes(mps),
            phantom_functions_supported=_bits(devcap, 4, 3),
            extended_tag_field_supported=_bit(devcap, 5),
            endpoint_l0s_acceptable_latency=_bits(devcap, 8, 6),
            endpoint_l1_acceptable_latency=_bits(devcap, 11, 9),
            role_based_error_reporting=_bit(devcap, 15),
            captured_slot_power_limit_value=_bits(devcap, 25, 18),
            captured_slot_power_limit_scale=_bits(devcap, 27, 26),
            function_level_reset_capability=_bit(devcap, 28),
        )

    devctl = _cap_u16(cfg, offset, PCIE_DEV_CTL_OFF, cap_end)
    if devctl is not None:
        mps = _bits(devctl, 7, 5)
        mrrs = _bits(devctl, 14, 12)
        fields["device_control"] = _reg(
            devctl, 2,
            correctable_error_reporting_enable=_bit(devctl, 0),
            non_fatal_error_reporting_enable=_bit(devctl, 1),
            fatal_error_reporting_enable=_bit(devctl, 2),
            unsupported_request_reporting_enable=_bit(devctl, 3),
            enable_relaxed_ordering=_bit(devctl, 4),
            max_payload_size=mps,
            max_payload_size_bytes=_payload_bytes(mps),
            extended_tag_field_enable=_bit(devctl, 8),
            phantom_functions_enable=_bit(devctl, 9),
            aux_power_pm_enable=_bit(devctl, 10),
            enable_no_snoop=_bit(devctl, 11),
            max_read_request_size=mrrs,
            max_read_request_size_bytes=_payload_bytes(mrrs),
            # Bit 15 is Bridge Configuration Retry Enable on bridges and
            # Initiate FLR on functions that predate Device Control 2.
            bridge_configuration_retry_or_initiate_flr=_bit(devctl, 15),
        )

    devstatus = _cap_u16(cfg, offset, PCIE_DEV_STATUS_OFF, cap_end)
    if devstatus is not None:
        fields["device_status"] = _reg(
            devstatus, 2,
            correctable_error_detected=_bit(devstatus, 0),
            non_fatal_error_detected=_bit(devstatus, 1),
            fatal_error_detected=_bit(devstatus, 2),
            unsupported_request_detected=_bit(devstatus, 3),
            aux_power_detected=_bit(devstatus, 4),
            transactions_pending=_bit(devstatus, 5),
        )

    linkcap = _cap_u32(cfg, offset, PCIE_LINK_CAP_OFF, cap_end)
    if linkcap is not None:
        speed = _bits(linkcap, 3, 0)
        aspm = _bits(linkcap, 11, 10)
        l0s_lat = _bits(linkcap, 14, 12)
        l1_lat = _bits(linkcap, 17, 15)
        fields["link_capabilities"] = _reg(
            linkcap, 4,
            max_link_speed=speed,
            max_link_speed_name=link_speed_name(speed),
            maximum_link_width=_bits(linkcap, 9, 4),
            aspm_support=aspm,
            aspm_support_name=ASPM_NAMES[aspm],
            l0s_exit_latency=l0s_lat,
            l0s_exit_latency_name=L0S_EXIT_LATENCY_NAMES[l0s_lat],
            l1_exit_latency=l1_lat,
            l1_exit_latency_name=L1_EXIT_LATENCY_NAMES[l1_lat],
            clock_power_management=_bit(linkcap, 18),
            surprise_down_error_reporting_capable=_bit(linkcap, 19),
            data_link_layer_link_active_reporting_capable=_bit(linkcap, 20),
            link_bandwidth_notification_capability=_bit(linkcap, 21),
            aspm_optionality_compliance=_bit(linkcap, 22),
            port_number=_bits(linkcap, 31, 24),
        )

    linkctl = _cap_u16(cfg, offset, PCIE_LINK_CTL_OFF, cap_end)
    if linkctl is not None:
        aspm_ctl = _bits(linkctl, 1, 0)
        fields["link_control"] = _reg(
            linkctl, 2,
            aspm_control=aspm_ctl,
            aspm_control_name=ASPM_NAMES[aspm_ctl],
            read_completion_boundary=_bit(linkctl, 3),
            link_disable=_bit(linkctl, 4),
            retrain_link=_bit(linkctl, 5),
            common_clock_configuration=_bit(linkctl, 6),
            extended_synch=_bit(linkctl, 7),
            enable_clock_power_management=_bit(linkctl, 8),
            hardware_autonomous_width_disable=_bit(linkctl, 9),
            link_bandwidth_management_interrupt_enable=_bit(linkctl, 10),
            link_autonomous_bandwidth_interrupt_enable=_bit(linkctl, 11),
        )

    linkstatus = _cap_u16(cfg, offset, PCIE_LINK_STATUS_OFF, cap_end)
    if linkstatus is not None:
        speed = _bits(linkstatus, 3, 0)
        fields["link_status"] = _reg(
            linkstatus, 2,
            current_link_speed=speed,
            current_link_speed_name=link_speed_name(speed),
            negotiated_link_width=_bits(linkstatus, 9, 4),
            link_training=_bit(linkstatus, 11),
            slot_clock_configuration=_bit(linkstatus, 12),
            data_link_layer_link_active=_bit(linkstatus, 13),
            link_bandwidth_management_status=_bit(linkstatus, 14),
            link_autonomous_bandwidth_status=_bit(linkstatus, 15),
        )

    if slot_implemented:
        slotcap = _cap_u32(cfg, offset, PCIE_SLOT_CAP_OFF, cap_end)
        if slotcap is not None:
            fields["slot_capabilities"] = _reg(
                slotcap, 4,
                attention_button_present=_bit(slotcap, 0),
                power_controller_present=_bit(slotcap, 1),
                mrl_sensor_present=_bit(slotcap, 2),
                attention_indicator_present=_bit(slotcap, 3),
                power_indicator_present=_bit(slotcap, 4),
                hot_plug_surprise=_bit(slotcap, 5),
                hot_plug_capable=_bit(slotcap, 6),
                slot_power_limit_value=_bits(slotcap, 14, 7),
                slot_power_limit_scale=_bits(slotcap, 16, 15),
                electromechanical_interlock_present=_bit(slotcap, 17),
                no_command_completed_support=_bit(slotcap, 18),
                physical_slot_number=_bits(slotcap, 31, 19),
            )
        slotctl = _cap_u16(cfg, offset, PCIE_SLOT_CTL_OFF, cap_end)
        if slotctl is not None:
            fields["slot_control"] = _reg(
                slotctl, 2,
                attention_button_pressed_enable=_bit(slotctl, 0),
                power_fault_detected_enable=_bit(slotctl, 1),
                mrl_sensor_changed_enable=_bit(slotctl, 2),
                presence_detect_changed_enable=_bit(slotctl, 3),
                command_completed_interrupt_enable=_bit(slotctl, 4),
                hot_plug_interrupt_enable=_bit(slotctl, 5),
                attention_indicator_control=_bits(slotctl, 7, 6),
                power_indicator_control=_bits(slotctl, 9, 8),
                power_controller_control=_bit(slotctl, 10),
                electromechanical_interlock_control=_bit(slotctl, 11),
                data_link_layer_state_changed_enable=_bit(slotctl, 12),
                auto_slot_power_limit_disable=_bit(slotctl, 13),
                in_band_pd_disable=_bit(slotctl, 14),
            )
        slotstatus = _cap_u16(cfg, offset, PCIE_SLOT_STATUS_OFF, cap_end)
        if slotstatus is not None:
            fields["slot_status"] = _reg(
                slotstatus, 2,
                attention_button_pressed=_bit(slotstatus, 0),
                power_fault_detected=_bit(slotstatus, 1),
                mrl_sensor_changed=_bit(slotstatus, 2),
                presence_detect_changed=_bit(slotstatus, 3),
                command_completed=_bit(slotstatus, 4),
                mrl_sensor_state=_bit(slotstatus, 5),
                presence_detect_state=_bit(slotstatus, 6),
                electromechanical_interlock_status=_bit(slotstatus, 7),
                data_link_layer_state_changed=_bit(slotstatus, 8),
            )

    if port_type == PCIE_PORT_ROOT:
        rootctl = _cap_u16(cfg, offset, PCIE_ROOT_CTL_OFF, cap_end)
        if rootctl is not None:
            fields["root_control"] = _reg(
                rootctl, 2,
                system_error_on_correctable_error_enable=_bit(rootctl, 0),
                system_error_on_non_fatal_error_enable=_bit(rootctl, 1),
                system_error_on_fatal_error_enable=_bit(rootctl, 2),
                pme_interrupt_enable=_bit(rootctl, 3),
                crs_software_visibility_enable=_bit(rootctl, 4),
            )
        rootcap = _cap_u16(cfg, offset, PCIE_ROOT_CAP_OFF, cap_end)
        if rootcap is not None:
            fields["root_capabilities"] = _reg(
                rootcap, 2,
                crs_software_visibility=_bit(rootcap, 0),
            )
        rootstatus = _cap_u32(cfg, offset, PCIE_ROOT_STATUS_OFF, cap_end)
        if rootstatus is not None:
            req_id = _bits(rootstatus, 15, 0)
            fields["root_status"] = _reg(
                rootstatus, 4,
                pme_requester_id=req_id,
                pme_requester_id_hex=f"0x{req_id:04X}",
                pme_status=_bit(rootstatus, 16),
                pme_pending=_bit(rootstatus, 17),
            )

    if version >= 2:
        devcap2 = _cap_u32(cfg, offset, PCIE_DEV_CAP2_OFF, cap_end)
        if devcap2 is not None:
            # Bit layout per PCIe Base Spec Device Capabilities 2:
            # LN System CLS is bits 15:14 (not 17:16); the 10-bit Tag
            # fields are single bits 16/17; OBFF is bits 19:18;
            # Extended Fmt / End-End TLP Prefix are bits 20/21;
            # Max End-End TLP Prefixes is bits 23:22 with encoding
            # 0->4, 1->1, 2->2, 3->3; Emergency Power Reduction
            # Supported is bits 25:24, its Initialization Required is
            # bit 26, and FRS Supported is bit 27.
            fields["device_capabilities_2"] = _reg(
                devcap2, 4,
                completion_timeout_ranges_supported=_bits(devcap2, 3, 0),
                completion_timeout_disable_supported=_bit(devcap2, 4),
                ari_forwarding_supported=_bit(devcap2, 5),
                atomicop_routing_supported=_bit(devcap2, 6),
                atomicop_32bit_completer_supported=_bit(devcap2, 7),
                atomicop_64bit_completer_supported=_bit(devcap2, 8),
                atomicop_128bit_cas_completer_supported=_bit(devcap2, 9),
                no_ro_enabled_pr_pr_passing=_bit(devcap2, 10),
                ltr_mechanism_supported=_bit(devcap2, 11),
                tph_completer_supported=_bits(devcap2, 13, 12),
                ln_system_cls=_bits(devcap2, 15, 14),
                ten_bit_tag_completer_supported=_bit(devcap2, 16),
                ten_bit_tag_requester_supported=_bit(devcap2, 17),
                obff_supported=_bits(devcap2, 19, 18),
                extended_fmt_field_supported=_bit(devcap2, 20),
                end_end_tlp_prefix_supported=_bit(devcap2, 21),
                max_end_end_tlp_prefixes=MAX_END_END_TLP_PREFIXES_DECODE[
                    _bits(devcap2, 23, 22)
                ],
                emergency_power_reduction_supported=_bits(devcap2, 25, 24),
                emergency_power_reduction_init_required=_bit(devcap2, 26),
                frs_supported=_bit(devcap2, 27),
            )
        devctl2 = _cap_u16(cfg, offset, PCIE_DEV_CTL2_OFF, cap_end)
        if devctl2 is not None:
            # Device Control 2: bit 11 is Emergency Power Reduction
            # Request, bit 12 is End-End TLP Prefix Blocking, and
            # OBFF Enable is the 2-bit field at bits 14:13.
            obff_enable = _bits(devctl2, 14, 13)
            fields["device_control_2"] = _reg(
                devctl2, 2,
                completion_timeout_value=_bits(devctl2, 3, 0),
                completion_timeout_disable=_bit(devctl2, 4),
                ari_forwarding_enable=_bit(devctl2, 5),
                atomicop_requester_enable=_bit(devctl2, 6),
                atomicop_egress_blocking=_bit(devctl2, 7),
                ido_request_enable=_bit(devctl2, 8),
                ido_completion_enable=_bit(devctl2, 9),
                ltr_mechanism_enable=_bit(devctl2, 10),
                emergency_power_reduction_request=_bit(devctl2, 11),
                end_end_tlp_prefix_blocking=_bit(devctl2, 12),
                obff_enable=obff_enable,
                obff_enable_name=OBFF_ENABLE_NAMES[obff_enable],
                initiate_flr=_bit(devctl2, 15),
            )
        linkcap2 = _cap_u32(cfg, offset, PCIE_LINK_CAP2_OFF, cap_end)
        if linkcap2 is not None:
            fields["link_capabilities_2"] = _reg(
                linkcap2, 4,
                supported_link_speeds=[
                    link_speed_name(enc) for enc in range(1, 8) if _bit(linkcap2, enc)
                ],
                crosslink_supported=_bit(linkcap2, 8),
                lower_skp_os_generation_supported_speeds=[
                    link_speed_name(enc)
                    for enc in range(1, 8)
                    if _bit(linkcap2, 15 + enc)
                ],
                lower_skp_os_reception_supported_speeds=[
                    link_speed_name(enc)
                    for enc in range(1, 8)
                    if _bit(linkcap2, 22 + enc)
                ],
            )
        linkctl2 = _cap_u16(cfg, offset, PCIE_LINK_CTL2_OFF, cap_end)
        if linkctl2 is not None:
            target = _bits(linkctl2, 3, 0)
            fields["link_control_2"] = _reg(
                linkctl2, 2,
                target_link_speed=target,
                target_link_speed_name=link_speed_name(target),
                enter_compliance=_bit(linkctl2, 4),
                hardware_autonomous_speed_disable=_bit(linkctl2, 5),
                selectable_de_emphasis=_bit(linkctl2, 6),
                transmit_margin=_bits(linkctl2, 9, 7),
                enter_modified_compliance=_bit(linkctl2, 10),
                compliance_sos=_bit(linkctl2, 11),
                compliance_preset_de_emphasis=_bits(linkctl2, 15, 12),
            )
        linkstatus2 = _cap_u16(cfg, offset, PCIE_LINK_STATUS2_OFF, cap_end)
        if linkstatus2 is not None:
            fields["link_status_2"] = _reg(
                linkstatus2, 2,
                current_de_emphasis_level=_bit(linkstatus2, 0),
                equalization_8gts_complete=_bit(linkstatus2, 1),
                equalization_8gts_phase_1_successful=_bit(linkstatus2, 2),
                equalization_8gts_phase_2_successful=_bit(linkstatus2, 3),
                equalization_8gts_phase_3_successful=_bit(linkstatus2, 4),
                link_equalization_request_8gts=_bit(linkstatus2, 5),
                equalization_16gts_complete=_bit(linkstatus2, 6),
                equalization_16gts_phase_1_successful=_bit(linkstatus2, 7),
                equalization_16gts_phase_2_successful=_bit(linkstatus2, 8),
                equalization_16gts_phase_3_successful=_bit(linkstatus2, 9),
                link_equalization_request_16gts=_bit(linkstatus2, 10),
            )
        if slot_implemented:
            slotcap2 = _cap_u32(cfg, offset, PCIE_SLOT_CAP2_OFF, cap_end)
            if slotcap2 is not None:
                fields["slot_capabilities_2"] = _reg(
                    slotcap2, 4,
                    in_band_pd_disable_supported=_bit(slotcap2, 0),
                )
    return fields


# ---------------- Extended Capability decoders ----------------
# Each decoder takes (cfg, offset, cap_end, ctx) and returns a fields
# dict. ctx carries cross-capability facts (currently the link width,
# used to bound per-lane registers). Register offsets are relative to
# the capability start and follow the PCIe Base Specification layout
# for each Extended Capability.
AER_UNCORRECTABLE_ERROR_BITS = {
    4: "Data Link Protocol Error",
    5: "Surprise Down Error",
    12: "Poisoned TLP Received",
    13: "Flow Control Protocol Error",
    14: "Completion Timeout",
    15: "Completer Abort",
    16: "Unexpected Completion",
    17: "Receiver Overflow",
    18: "Malformed TLP",
    19: "ECRC Error",
    20: "Unsupported Request Error",
    21: "ACS Violation",
    22: "Uncorrectable Internal Error",
    23: "MC Blocked TLP",
    24: "AtomicOp Egress Blocked",
    25: "TLP Prefix Blocked Error",
    26: "Poisoned TLP Egress Blocked",
}
AER_CORRECTABLE_ERROR_BITS = {
    0: "Receiver Error",
    6: "Bad TLP",
    7: "Bad DLLP",
    8: "REPLAY_NUM Rollover",
    12: "Replay Timer Timeout",
    13: "Advisory Non-Fatal Error",
    14: "Corrected Internal Error",
    15: "Header Log Overflow",
}
AER_ROOT_STATUS_BITS = {
    0: "ERR_COR Received",
    1: "Multiple ERR_COR Received",
    2: "ERR_FATAL/NONFATAL Received",
    3: "Multiple ERR_FATAL/NONFATAL Received",
    4: "First Uncorrectable Fatal",
    5: "Non-Fatal Error Messages Received",
    6: "Fatal Error Messages Received",
}


def _error_names(value: int, table: dict) -> list:
    names = []
    for bit in range(32):
        if value & (1 << bit):
            names.append(table.get(bit, f"Reserved bit {bit}"))
    return names


def decode_aer(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Advanced Error Reporting (0x0001)."""
    fields = {}
    uncor_status = _cap_u32(cfg, offset, 0x04, cap_end)
    if uncor_status is not None:
        fields["uncorrectable_error_status"] = _reg(
            uncor_status, 4,
            errors=_error_names(uncor_status, AER_UNCORRECTABLE_ERROR_BITS),
        )
    uncor_mask = _cap_u32(cfg, offset, 0x08, cap_end)
    if uncor_mask is not None:
        fields["uncorrectable_error_mask"] = _reg(
            uncor_mask, 4,
            masked_errors=_error_names(uncor_mask, AER_UNCORRECTABLE_ERROR_BITS),
        )
    uncor_severity = _cap_u32(cfg, offset, 0x0C, cap_end)
    if uncor_severity is not None:
        fields["uncorrectable_error_severity"] = _reg(
            uncor_severity, 4,
            fatal_errors=_error_names(uncor_severity, AER_UNCORRECTABLE_ERROR_BITS),
        )
    cor_status = _cap_u32(cfg, offset, 0x10, cap_end)
    if cor_status is not None:
        fields["correctable_error_status"] = _reg(
            cor_status, 4,
            errors=_error_names(cor_status, AER_CORRECTABLE_ERROR_BITS),
        )
    cor_mask = _cap_u32(cfg, offset, 0x14, cap_end)
    if cor_mask is not None:
        fields["correctable_error_mask"] = _reg(
            cor_mask, 4,
            masked_errors=_error_names(cor_mask, AER_CORRECTABLE_ERROR_BITS),
        )
    adv_ctl = _cap_u32(cfg, offset, 0x18, cap_end)
    if adv_ctl is not None:
        fields["advanced_error_capabilities_and_control"] = _reg(
            adv_ctl, 4,
            first_error_pointer=_bits(adv_ctl, 4, 0),
            ecrc_generation_capable=_bit(adv_ctl, 5),
            ecrc_generation_enable=_bit(adv_ctl, 6),
            ecrc_check_capable=_bit(adv_ctl, 7),
            ecrc_check_enable=_bit(adv_ctl, 8),
            multiple_header_recording_capable=_bit(adv_ctl, 9),
            multiple_header_recording_enable=_bit(adv_ctl, 10),
            tlp_prefix_log_present=_bit(adv_ctl, 11),
            completion_timeout_prefix_header_log_capable=_bit(adv_ctl, 12),
        )
    header_log = []
    for i in range(4):
        dword = _cap_u32(cfg, offset, 0x1C + i * 4, cap_end)
        if dword is None:
            break
        header_log.append(f"0x{dword:08X}")
    if header_log:
        fields["header_log"] = header_log
    root_cmd = _cap_u32(cfg, offset, 0x2C, cap_end)
    if root_cmd is not None:
        fields["root_error_command"] = _reg(
            root_cmd, 4,
            correctable_error_reporting_enable=_bit(root_cmd, 0),
            non_fatal_error_reporting_enable=_bit(root_cmd, 1),
            fatal_error_reporting_enable=_bit(root_cmd, 2),
        )
    root_status = _cap_u32(cfg, offset, 0x30, cap_end)
    if root_status is not None:
        fields["root_error_status"] = _reg(
            root_status, 4,
            flags=_error_names(root_status & 0x7F, AER_ROOT_STATUS_BITS),
            advanced_error_interrupt_message_number=_bits(root_status, 31, 27),
        )
    err_src = _cap_u32(cfg, offset, 0x34, cap_end)
    if err_src is not None:
        cor_id = _bits(err_src, 15, 0)
        fatal_id = _bits(err_src, 31, 16)
        fields["error_source_identification"] = _reg(
            err_src, 4,
            correctable_error_source_id=cor_id,
            correctable_error_source_id_hex=f"0x{cor_id:04X}",
            fatal_nonfatal_error_source_id=fatal_id,
            fatal_nonfatal_error_source_id_hex=f"0x{fatal_id:04X}",
        )
    if adv_ctl is not None and _bit(adv_ctl, 11):
        prefix_log = []
        for i in range(4):
            dword = _cap_u32(cfg, offset, 0x38 + i * 4, cap_end)
            if dword is None:
                break
            prefix_log.append(f"0x{dword:08X}")
        if prefix_log:
            fields["tlp_prefix_log"] = prefix_log
    return fields


ACS_BIT_NAMES = [
    (0, "source_validation"),
    (1, "translation_blocking"),
    (2, "p2p_request_redirect"),
    (3, "p2p_completion_redirect"),
    (4, "upstream_forwarding"),
    (5, "p2p_egress_control"),
    (6, "direct_translated_p2p"),
]


def decode_acs(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Access Control Services (0x000D)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["acs_capability"] = _reg(
            cap, 2,
            **{f"{name}_supported": _bit(cap, bit) for bit, name in ACS_BIT_NAMES},
        )
    ctl = _cap_u16(cfg, offset, 0x06, cap_end)
    if ctl is not None:
        fields["acs_control"] = _reg(
            ctl, 2,
            **{f"{name}_enable": _bit(ctl, bit) for bit, name in ACS_BIT_NAMES},
        )
    if cap is not None and _bit(cap, 5):
        # Egress Control Vector: up to 128 bits (4 dwords) at +0x08,
        # present only when ACS P2P Egress Control is supported.
        vector = []
        for i in range(4):
            dword = _cap_u32(cfg, offset, 0x08 + i * 4, cap_end)
            if dword is None:
                break
            vector.append(f"0x{dword:08X}")
        if vector:
            fields["acs_egress_control_vector"] = vector
    return fields


def decode_sriov(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Single Root I/O Virtualization (0x0010)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["sriov_capabilities"] = _reg(
            cap, 4,
            vf_migration_capable=_bit(cap, 0),
            ari_capable_hierarchy=_bit(cap, 1),
            vf_migration_interrupt_message_number=_bits(cap, 31, 21),
        )
    ctl = _cap_u16(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["sriov_control"] = _reg(
            ctl, 2,
            vf_enable=_bit(ctl, 0),
            vf_migration_enable=_bit(ctl, 1),
            vf_migration_interrupt_enable=_bit(ctl, 2),
            vf_memory_space_enable=_bit(ctl, 3),
            ari_capable_hierarchy_enable=_bit(ctl, 4),
        )
    status = _cap_u16(cfg, offset, 0x0A, cap_end)
    if status is not None:
        fields["sriov_status"] = _reg(
            status, 2,
            vf_migration_status=_bit(status, 0),
        )
    initial_vfs = _cap_u16(cfg, offset, 0x0C, cap_end)
    if initial_vfs is not None:
        fields["initial_vfs"] = initial_vfs
    total_vfs = _cap_u16(cfg, offset, 0x0E, cap_end)
    if total_vfs is not None:
        fields["total_vfs"] = total_vfs
    num_vfs = _cap_u16(cfg, offset, 0x10, cap_end)
    if num_vfs is not None:
        fields["num_vfs"] = num_vfs
    if offset + 0x13 <= cap_end:
        dep_link = _u8(cfg, offset + 0x12)
        if dep_link is not None:
            fields["function_dependency_link"] = dep_link
    first_vf_offset = _cap_u16(cfg, offset, 0x14, cap_end)
    if first_vf_offset is not None:
        fields["first_vf_offset"] = first_vf_offset
    vf_stride = _cap_u16(cfg, offset, 0x16, cap_end)
    if vf_stride is not None:
        fields["vf_stride"] = vf_stride
    vf_device_id = _cap_u16(cfg, offset, 0x1A, cap_end)
    if vf_device_id is not None:
        fields["vf_device_id"] = vf_device_id
        fields["vf_device_id_hex"] = f"0x{vf_device_id:04X}"
    # Supported Page Sizes: bit n means a 2^(n+12)-byte page size.
    supported = _cap_u32(cfg, offset, 0x1C, cap_end)
    if supported is not None:
        fields["supported_page_sizes"] = _reg(
            supported, 4,
            page_sizes=[
                _format_size(1 << (12 + i)) for i in range(32) if supported & (1 << i)
            ],
            page_sizes_bytes=[1 << (12 + i) for i in range(32) if supported & (1 << i)],
        )
    system = _cap_u32(cfg, offset, 0x20, cap_end)
    if system is not None:
        selected = [i for i in range(32) if system & (1 << i)]
        fields["system_page_size"] = _reg(
            system, 4,
            page_size=_format_size(1 << (12 + selected[0])) if len(selected) == 1 else None,
            page_size_bytes=(1 << (12 + selected[0])) if len(selected) == 1 else None,
        )
    vf_bars = []
    for i in range(6):
        bar = _cap_u32(cfg, offset, 0x24 + i * 4, cap_end)
        if bar is None:
            break
        vf_bars.append(
            {"index": i, "value": bar, "value_hex": f"0x{bar:08X}", "kind": decode_bar(bar)}
        )
    if vf_bars:
        fields["vf_bars"] = vf_bars
    mig_offset = _cap_u32(cfg, offset, 0x40, cap_end)
    if mig_offset is not None:
        fields["vf_migration_state_array_offset"] = _reg(
            mig_offset, 4,
            bir=_bits(mig_offset, 2, 0),
            array_offset_bytes=_bits(mig_offset, 31, 3) << 3,
        )
    return fields


def decode_resizable_bar(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Resizable BAR (0x0015).

    The capability repeats one Capability/Control dword pair per
    resizable BAR. The first Capability dword's Number of Resizable
    BARs field (bits 4:3) encodes (count - 1). Supported-size mask
    bit (12 + n) and Control BAR Size value n both mean 2^(20 + n)
    bytes (n = 0 is 1 MiB).
    """
    fields = {}
    first_cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if first_cap is None:
        return fields
    count = _bits(first_cap, 4, 3) + 1
    fields["number_of_resizable_bars"] = count
    bars = []
    for i in range(count):
        rel = 0x04 + i * 8
        cap = _cap_u32(cfg, offset, rel, cap_end)
        ctl = _cap_u32(cfg, offset, rel + 4, cap_end)
        if cap is None or ctl is None:
            break
        sizes_mask = _bits(cap, 31, 12)
        current_enc = _bits(ctl, 13, 8)
        current_bytes = 1 << (20 + current_enc)
        bars.append(
            {
                "bar_index": _bits(cap, 2, 0),
                "capability": _reg(cap, 4),
                "supported_sizes_mask": sizes_mask,
                "supported_sizes_mask_hex": f"0x{sizes_mask:05X}",
                "supported_sizes": [
                    _format_size(1 << (20 + n)) for n in range(20) if sizes_mask & (1 << n)
                ],
                "supported_sizes_bytes": [
                    1 << (20 + n) for n in range(20) if sizes_mask & (1 << n)
                ],
                "control": _reg(ctl, 4),
                "control_bar_index": _bits(ctl, 2, 0),
                "current_size_encoding": current_enc,
                "current_size": _format_size(current_bytes),
                "current_size_bytes": current_bytes,
            }
        )
    if bars:
        fields["bars"] = bars
    return fields


def decode_secondary_pcie(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Secondary PCI Express (0x0019): Link Control 3, Lane Error Status,
    and the per-lane Equalization Control registers."""
    fields = {}
    lc3 = _cap_u32(cfg, offset, 0x04, cap_end)
    if lc3 is not None:
        fields["link_control_3"] = _reg(
            lc3, 4,
            perform_equalization=_bit(lc3, 0),
            link_equalization_request_interrupt_enable=_bit(lc3, 1),
        )
    lane_err = _cap_u32(cfg, offset, 0x08, cap_end)
    if lane_err is not None:
        fields["lane_error_status"] = _reg(
            lane_err, 4,
            lanes_with_errors=[i for i in range(32) if lane_err & (1 << i)],
        )
    # Equalization Control is one 16-bit register per lane from +0x0C;
    # the lane count comes from the link width when known.
    lane_count = ctx.get("link_width") or 32
    lanes = []
    for lane in range(min(lane_count, 32)):
        val = _cap_u16(cfg, offset, 0x0C + lane * 2, cap_end)
        if val is None:
            break
        lanes.append(
            {
                "lane": lane,
                "value": val,
                "value_hex": f"0x{val:04X}",
                "downstream_port_transmitter_preset": _bits(val, 3, 0),
                "downstream_port_receiver_preset_hint": _bits(val, 7, 4),
                "upstream_port_transmitter_preset": _bits(val, 11, 8),
                "upstream_port_receiver_preset_hint": _bits(val, 15, 12),
            }
        )
    if lanes:
        fields["equalization_control"] = lanes
    return fields


DPC_TRIGGER_REASONS = {
    0: "Uncorrectable Non-Fatal Error",
    1: "Uncorrectable Fatal Error",
    2: "ERR_NONFATAL Message Received",
    3: "ERR_FATAL Message Received",
}
DPC_TRIGGER_REASON_EXTENSIONS = {
    0: "Reason in Trigger Reason field",
    1: "Software Trigger",
    2: "RP PIO Error",
    3: "Reserved",
}


def decode_dpc(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Downstream Port Containment (0x001D)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["dpc_capability"] = _reg(
            cap, 2,
            interrupt_message_number=_bits(cap, 4, 0),
            # RP PIO Log Size: 0 = 2 DWords of RP PIO Header Log, 1 = 4 DWords.
            rp_pio_log_size_dw=4 if _bit(cap, 5) else 2,
            poisoned_tlp_egress_blocked_error_logging_capable=_bit(cap, 6),
            software_triggering_supported=_bit(cap, 7),
            rp_extensions_for_pio_error_logging_supported=_bit(cap, 10),
            dl_active_err_cor_signaling_supported=_bit(cap, 11),
        )
    ctl = _cap_u16(cfg, offset, 0x06, cap_end)
    if ctl is not None:
        fields["dpc_control"] = _reg(
            ctl, 2,
            dpc_trigger_enable_nonfatal=_bit(ctl, 0),
            dpc_trigger_enable_fatal=_bit(ctl, 1),
            dpc_interrupt_enable=_bit(ctl, 2),
            software_trigger=_bit(ctl, 3),
            poisoned_tlp_egress_blocking_enable=_bit(ctl, 4),
            dl_active_err_cor_signaling_enable=_bit(ctl, 5),
        )
    status = _cap_u16(cfg, offset, 0x08, cap_end)
    if status is not None:
        reason = _bits(status, 1, 0)
        reason_ext = _bits(status, 7, 6)
        fields["dpc_status"] = _reg(
            status, 2,
            trigger_reason=reason,
            trigger_reason_name=DPC_TRIGGER_REASONS[reason],
            dpc_interrupt_status=_bit(status, 2),
            dpc_trigger_status=_bit(status, 3),
            rp_busy=_bit(status, 4),
            trigger_reason_extension=reason_ext,
            trigger_reason_extension_name=DPC_TRIGGER_REASON_EXTENSIONS[reason_ext],
            dl_active_err_cor_status=_bit(status, 8),
        )
    src_id = _cap_u16(cfg, offset, 0x0A, cap_end)
    if src_id is not None:
        fields["dpc_error_source_id"] = src_id
        fields["dpc_error_source_id_hex"] = f"0x{src_id:04X}"
    # RP PIO registers are decoded as raw values; their bit meanings
    # mirror the AER uncorrectable-error tables.
    for rel, key in (
        (0x0C, "rp_pio_status"),
        (0x10, "rp_pio_mask"),
        (0x14, "rp_pio_severity"),
        (0x18, "rp_pio_system_error_control"),
        (0x1C, "rp_pio_exception"),
    ):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is not None:
            fields[key] = _reg(val, 4)
    return fields


def _t_power_on_us(value: int, scale: int) -> int:
    """L1SS T_POWER_ON encoding: microseconds = Value * 2^Scale."""
    return value * (1 << scale)


def decode_l1ss(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """L1 PM Substates (0x001E)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        val = _bits(cap, 31, 24)
        scale = _bits(cap, 23, 16)
        fields["l1_pm_substates_capabilities"] = _reg(
            cap, 4,
            pci_pm_l12_supported=_bit(cap, 0),
            pci_pm_l11_supported=_bit(cap, 1),
            aspm_l12_supported=_bit(cap, 2),
            aspm_l11_supported=_bit(cap, 3),
            l1_pm_substates_supported=_bit(cap, 4),
            port_common_mode_restore_time_us=_bits(cap, 15, 8),
            port_t_power_on_scale=scale,
            port_t_power_on_value=val,
            port_t_power_on_us=_t_power_on_us(val, scale),
        )
    ctl1 = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl1 is not None:
        val = _bits(ctl1, 31, 24)
        scale = _bits(ctl1, 23, 16)
        fields["l1_pm_substates_control_1"] = _reg(
            ctl1, 4,
            pci_pm_l12_enable=_bit(ctl1, 0),
            pci_pm_l11_enable=_bit(ctl1, 1),
            aspm_l12_enable=_bit(ctl1, 2),
            aspm_l11_enable=_bit(ctl1, 3),
            l12_threshold_value=_bits(ctl1, 9, 4),
            common_mode_restore_time_us=_bits(ctl1, 15, 8),
            t_power_on_scale=scale,
            t_power_on_value=val,
            t_power_on_us=_t_power_on_us(val, scale),
        )
    ctl2 = _cap_u32(cfg, offset, 0x0C, cap_end)
    if ctl2 is not None:
        val = _bits(ctl2, 7, 3)
        scale = _bits(ctl2, 1, 0)
        fields["l1_pm_substates_control_2"] = _reg(
            ctl2, 4,
            t_power_on_scale=scale,
            t_power_on_value=val,
            t_power_on_us=_t_power_on_us(val, scale),
        )
    return fields


EXT_CAP_DECODERS = {
    0x0001: decode_aer,
    0x000D: decode_acs,
    0x0010: decode_sriov,
    0x0015: decode_resizable_bar,
    0x0019: decode_secondary_pcie,
    0x001D: decode_dpc,
    0x001E: decode_l1ss,
}


# ---------------- whole-config decode ----------------
def _cap_end(ofs: int, offsets: list, limit: int) -> int:
    """End bound for the capability at ofs: the next capability start
    above ofs, or limit when none follows. The linked-list next
    pointer alone is not a safe bound, since the chain is not
    guaranteed to be in ascending offset order."""
    following = [o for o in offsets if o > ofs]
    return min(following) if following else limit


def decode_capabilities(cfg: bytes) -> list:
    """Decode the standard Capabilities List into structured entries."""
    caps = walk_capabilities(cfg)
    offsets = sorted(ofs for ofs, _, _ in caps)
    limit = min(PCI_CONFIG_SIZE_STD, len(cfg))
    decoded = []
    for ofs, capid, nxt in caps:
        cap_end = _cap_end(ofs, offsets, limit)
        entry = {
            "offset": ofs,
            "offset_hex": f"0x{ofs:02X}",
            "id": capid,
            "id_hex": f"0x{capid:02X}",
            "name": PCI_CAP_NAMES.get(capid, f"Unknown (0x{capid:02X})"),
            "next_offset": nxt,
            "fields": {},
        }
        if capid == PCIE_CAP_ID:
            entry["fields"] = decode_pcie_cap(cfg, ofs, cap_end)
        decoded.append(entry)
    return decoded


def decode_extended_capabilities(cfg: bytes) -> list:
    """Decode PCIe Extended Capabilities into structured entries."""
    # Cross-capability context: negotiated (else maximum) link width,
    # used to bound per-lane registers such as Equalization Control.
    ctx = {}
    pcie_off = find_pcie_cap_from_cfg(cfg)
    if pcie_off is not None:
        link_status = _u16(cfg, pcie_off + PCIE_LINK_STATUS_OFF)
        width = _bits(link_status, 9, 4) if link_status is not None else 0
        if not width:
            link_cap = _u32(cfg, pcie_off + PCIE_LINK_CAP_OFF)
            width = _bits(link_cap, 9, 4) if link_cap is not None else 0
        if width:
            ctx["link_width"] = width

    caps = walk_extended_capabilities(cfg)
    offsets = sorted(ofs for ofs, _, _, _ in caps)
    decoded = []
    for ofs, capid, nxt, ver in caps:
        cap_end = _cap_end(ofs, offsets, len(cfg))
        entry = {
            "offset": ofs,
            "offset_hex": f"0x{ofs:03X}",
            "id": capid,
            "id_hex": f"0x{capid:04X}",
            "version": ver,
            "name": PCIE_EXT_CAP_NAMES.get(capid, f"Unknown (0x{capid:04X})"),
            "next_offset": nxt,
            "fields": {},
        }
        decoder = EXT_CAP_DECODERS.get(capid)
        if decoder is not None:
            entry["fields"] = decoder(cfg, ofs, cap_end, ctx)
        decoded.append(entry)
    return decoded


def decode_config(cfg: bytes, bdf: Optional[str] = None) -> dict:
    """Decode a whole config-space snapshot into one structured dict.

    Schema: {"device": {...}, "header": {...}, "capabilities": [...],
    "extended_capabilities": [...]}. Each capability entry carries
    offset/id/name plus a "fields" dict of decoded registers; each
    register is {"value": int, "value_hex": str, <subfields...>}.
    """
    header = decode_header(cfg)
    device = {}
    if bdf is not None:
        device["bdf"] = normalize_bdf(bdf)
    device.update(
        {
            "vendor_id": header["vendor_id"],
            "vendor_id_hex": f"0x{header['vendor_id']:04X}",
            "device_id": header["device_id"],
            "device_id_hex": f"0x{header['device_id']:04X}",
            "header_type": header["header_type"],
            "class_code": header["class_code_combined"],
            "class_name": header["class_name"],
        }
    )
    return {
        "device": device,
        "header": header,
        "capabilities": decode_capabilities(cfg),
        "extended_capabilities": decode_extended_capabilities(cfg),
    }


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


def decode_header(cfg: bytes) -> dict:
    """Decode the 64-byte PCI header into a structured dict.

    Type 0 and Type 1 layouts are decoded field by field; other header
    types fall back to raw dwords. Raises ValueError if cfg is shorter
    than the 64-byte header.
    """
    if len(cfg) < 64:
        raise ValueError(f"Config space too short to decode header: got {len(cfg)} bytes")
    vendor, device = struct.unpack_from("<HH", cfg, 0x00)
    command, status = struct.unpack_from("<HH", cfg, 0x04)
    rev, prog_if, subclass, classcode = struct.unpack_from("<BBBB", cfg, 0x08)
    cacheline, latency, header_type, bist = struct.unpack_from("<BBBB", cfg, 0x0C)
    combined_class = (classcode << 16) | (subclass << 8) | prog_if
    header = {
        "vendor_id": vendor,
        "device_id": device,
        "command": command,
        "status": status,
        "revision_id": rev,
        "prog_if": prog_if,
        "subclass": subclass,
        "class_code": classcode,
        "class_code_combined": f"0x{combined_class:06X}",
        "class_name": class_name(classcode, subclass, prog_if),
        "cache_line_size": cacheline,
        "latency_timer": latency,
        "header_type": header_type & 0x7F,
        "header_type_raw": header_type,
        "bist": bist,
    }

    def bars(count):
        result = []
        i = 0
        while i < count:
            bar, = struct.unpack_from("<I", cfg, 0x10 + i * 4)
            is_io = bool(bar & 0x1)
            mem_type = (bar >> 1) & 0x3
            prefetchable = bool(bar & 0x8) and not is_io
            if not is_io and mem_type == 0x2:
                # 64-bit memory BAR: BARn+1 holds address bits 63:32,
                # so the pair is a single BAR, not two independent
                # ones. ``value`` is the merged 64-bit base address;
                # the raw dwords are kept for debugging.
                address_low = bar & 0xFFFFFFF0
                if i + 1 < count:
                    high, = struct.unpack_from("<I", cfg, 0x10 + (i + 1) * 4)
                    address = (high << 32) | address_low
                    result.append(
                        {
                            "index": i,
                            "value": address,
                            "value_hex": f"0x{address:016X}",
                            "kind": decode_bar(bar),
                            "prefetchable": prefetchable,
                            "address": address,
                            "address_hex": f"0x{address:016X}",
                            "raw_low": bar,
                            "raw_low_hex": f"0x{bar:08X}",
                            "raw_high": high,
                            "raw_high_hex": f"0x{high:08X}",
                        }
                    )
                    i += 2
                else:
                    # Truncated 64-bit BAR in the last header slot:
                    # no upper dword exists, so report the low half
                    # alone instead of reading past the BAR block.
                    result.append(
                        {
                            "index": i,
                            "value": address_low,
                            "value_hex": f"0x{address_low:016X}",
                            "kind": decode_bar(bar),
                            "prefetchable": prefetchable,
                            "address": address_low,
                            "address_hex": f"0x{address_low:016X}",
                            "raw_low": bar,
                            "raw_low_hex": f"0x{bar:08X}",
                            "raw_high": None,
                            "raw_high_hex": None,
                        }
                    )
                    i += 1
                continue
            address = (bar & 0xFFFFFFFC) if is_io else (bar & 0xFFFFFFF0)
            result.append(
                {
                    "index": i,
                    "value": bar,
                    "value_hex": f"0x{bar:08X}",
                    "kind": decode_bar(bar),
                    "prefetchable": prefetchable,
                    "address": address,
                    "address_hex": f"0x{address:08X}",
                }
            )
            i += 1
        return result

    htype = header["header_type"]
    if htype == PCI_HEADER_TYPE_NORMAL:
        header["bars"] = bars(6)
        cardbus, = struct.unpack_from("<I", cfg, 0x28)
        header["cardbus_cis_ptr"] = cardbus
        subsys_vendor, subsys_id = struct.unpack_from("<HH", cfg, 0x2C)
        header["subsystem_vendor_id"] = subsys_vendor
        header["subsystem_id"] = subsys_id
        exp_rom, = struct.unpack_from("<I", cfg, 0x30)
        header["expansion_rom_bar"] = exp_rom
        header["capabilities_ptr"] = cfg[0x34]
        intr_line, intr_pin, min_gnt, max_lat = struct.unpack_from("<BBBB", cfg, 0x3C)
        header["interrupt_line"] = intr_line
        header["interrupt_pin"] = intr_pin
        header["min_gnt"] = min_gnt
        header["max_lat"] = max_lat
    elif htype == PCI_HEADER_TYPE_BRIDGE:
        header["bars"] = bars(2)
        primary, secondary, subordinate, sec_latency = struct.unpack_from("<BBBB", cfg, 0x18)
        header["primary_bus"] = primary
        header["secondary_bus"] = secondary
        header["subordinate_bus"] = subordinate
        header["secondary_latency_timer"] = sec_latency
        io_base, io_limit, sec_status = struct.unpack_from("<BBH", cfg, 0x1C)
        header["io_base"] = io_base
        header["io_limit"] = io_limit
        header["secondary_status"] = sec_status
        mem_base, mem_limit = struct.unpack_from("<HH", cfg, 0x20)
        header["memory_base"] = mem_base
        header["memory_limit"] = mem_limit
        pref_base, pref_limit = struct.unpack_from("<HH", cfg, 0x24)
        header["prefetchable_memory_base"] = pref_base
        header["prefetchable_memory_limit"] = pref_limit
        pref_base_upper, = struct.unpack_from("<I", cfg, 0x28)
        header["prefetchable_base_upper"] = pref_base_upper
        pref_limit_upper, = struct.unpack_from("<I", cfg, 0x2C)
        header["prefetchable_limit_upper"] = pref_limit_upper
        io_base_upper, io_limit_upper = struct.unpack_from("<HH", cfg, 0x30)
        header["io_base_upper"] = io_base_upper
        header["io_limit_upper"] = io_limit_upper
        header["capabilities_ptr"] = cfg[0x34]
        exp_rom, = struct.unpack_from("<I", cfg, 0x38)
        header["expansion_rom_bar"] = exp_rom
        intr_line, intr_pin, bridge_ctl = struct.unpack_from("<BBH", cfg, 0x3C)
        header["interrupt_line"] = intr_line
        header["interrupt_pin"] = intr_pin
        header["bridge_control"] = bridge_ctl
    else:
        raw = []
        for ofs in range(0x10, 0x40, 4):
            val, = struct.unpack_from("<I", cfg, ofs)
            raw.append({"offset": ofs, "value": val, "value_hex": f"0x{val:08X}"})
        header["raw_dwords"] = raw
    return header


def render_header(header: dict):
    """Print a decoded header dict as the classic field table."""
    print_table_header("<PCI header>")
    field(0x00, "15:0", "Vendor ID", "RO", header["vendor_id"], 4)
    field(0x02, "15:0", "Device ID", "RO", header["device_id"], 4)
    field(0x04, "15:0", "Command", "RW", header["command"], 4)
    field(0x06, "15:0", "Status", "RO/RC", header["status"], 4)
    field(0x08, "7:0", "Revision ID", "RO", header["revision_id"], 2)
    field(0x09, "7:0", "Prog IF", "RO", header["prog_if"], 2)
    field(0x0A, "7:0", "Subclass", "RO", header["subclass"], 2)
    field(0x0B, "7:0", "Class Code", "RO", header["class_code"], 2)
    print(f"Class: {header['class_code_combined']} ({header['class_name']})")
    field(0x0C, "7:0", "Cache Line Size", "RW", header["cache_line_size"], 2)
    field(0x0D, "7:0", "Latency Timer", "RW", header["latency_timer"], 2)
    field(0x0E, "7:0", "Header Type", "RO", header["header_type_raw"], 2)
    field(0x0F, "7:0", "BIST", "RO/WO", header["bist"], 2)

    def render_bar(bar):
        # A merged 64-bit BAR spans two header dwords: show the
        # combined 64-bit address once, labelled with both indices.
        if bar["kind"].startswith("Mem64"):
            if bar.get("raw_high") is not None:
                label = f"BAR{bar['index']}-{bar['index'] + 1} ({bar['kind']})"
            else:
                label = f"BAR{bar['index']} ({bar['kind']})"
            field(0x10 + bar["index"] * 4, "63:0", label, "RW", bar["value"], 16)
        else:
            field(
                0x10 + bar["index"] * 4, "31:0",
                f"BAR{bar['index']} ({bar['kind']})", "RW", bar["value"], 8,
            )

    htype = header["header_type"]
    if htype == PCI_HEADER_TYPE_NORMAL:
        for bar in header["bars"]:
            render_bar(bar)
        field(0x28, "31:0", "CardBus CIS Ptr", "RO", header["cardbus_cis_ptr"], 8)
        field(0x2C, "15:0", "Subsystem Vendor ID", "RO", header["subsystem_vendor_id"], 4)
        field(0x2E, "15:0", "Subsystem ID", "RO", header["subsystem_id"], 4)
        field(0x30, "31:0", "Expansion ROM BAR", "RW", header["expansion_rom_bar"], 8)
        field(0x34, "7:0", "Capabilities Ptr", "RO", header["capabilities_ptr"], 2)
        field(0x3C, "7:0", "Interrupt Line", "RW", header["interrupt_line"], 2)
        field(0x3D, "7:0", "Interrupt Pin", "RO", header["interrupt_pin"], 2)
        field(0x3E, "7:0", "Min_Gnt", "RO", header["min_gnt"], 2)
        field(0x3F, "7:0", "Max_Lat", "RO", header["max_lat"], 2)
    elif htype == PCI_HEADER_TYPE_BRIDGE:
        for bar in header["bars"]:
            render_bar(bar)
        field(0x18, "7:0", "Primary Bus", "RW", header["primary_bus"], 2)
        field(0x19, "7:0", "Secondary Bus", "RW", header["secondary_bus"], 2)
        field(0x1A, "7:0", "Subordinate Bus", "RW", header["subordinate_bus"], 2)
        field(0x1B, "7:0", "Secondary Latency Timer", "RW", header["secondary_latency_timer"], 2)
        field(0x1C, "7:0", "IO Base", "RW", header["io_base"], 2)
        field(0x1D, "7:0", "IO Limit", "RW", header["io_limit"], 2)
        field(0x1E, "15:0", "Secondary Status", "RO/RC", header["secondary_status"], 4)
        field(0x20, "15:0", "Memory Base", "RW", header["memory_base"], 4)
        field(0x22, "15:0", "Memory Limit", "RW", header["memory_limit"], 4)
        field(0x24, "15:0", "Prefetchable Memory Base", "RW", header["prefetchable_memory_base"], 4)
        field(0x26, "15:0", "Prefetchable Memory Limit", "RW", header["prefetchable_memory_limit"], 4)
        field(0x28, "31:0", "Prefetchable Base Upper", "RW", header["prefetchable_base_upper"], 8)
        field(0x2C, "31:0", "Prefetchable Limit Upper", "RW", header["prefetchable_limit_upper"], 8)
        field(0x30, "15:0", "IO Base Upper", "RW", header["io_base_upper"], 4)
        field(0x32, "15:0", "IO Limit Upper", "RW", header["io_limit_upper"], 4)
        field(0x34, "7:0", "Capabilities Ptr", "RO", header["capabilities_ptr"], 2)
        field(0x38, "31:0", "Expansion ROM BAR", "RW", header["expansion_rom_bar"], 8)
        field(0x3C, "7:0", "Interrupt Line", "RW", header["interrupt_line"], 2)
        field(0x3D, "7:0", "Interrupt Pin", "RO", header["interrupt_pin"], 2)
        field(0x3E, "15:0", "Bridge Control", "RW", header["bridge_control"], 4)
    else:
        print(f"Unsupported Header Type {htype}: showing raw dwords 0x10-0x3F")
        for dword in header["raw_dwords"]:
            field(dword["offset"], "31:0", f"Dword 0x{dword['offset']:02X}", "RO", dword["value"], 8)


def print_header(cfg: bytes):
    """Print the PCI header, branching on Header Type (Type 0 vs Type 1)."""
    render_header(decode_header(cfg))


# ---------------- text rendering of decoded fields ----------------
_LABEL_TOKENS = {
    "acs": "ACS", "aer": "AER", "ari": "ARI", "aspm": "ASPM",
    "atomicop": "AtomicOp", "bar": "BAR", "bars": "BARs", "bcr": "BCR",
    "bir": "BIR", "cas": "CAS", "cls": "CLS", "cm": "CM", "crs": "CRS",
    "dl": "DL", "dllp": "DLLP", "dpc": "DPC", "dw": "DW", "ecrc": "ECRC",
    "err": "ERR", "flr": "FLR", "fmt": "Fmt", "frs": "FRS", "gts": "GT/s", "id": "ID",
    "ido": "IDO", "l0s": "L0s", "l1": "L1", "l11": "L1.1", "l12": "L1.2",
    "ln": "LN", "ltr": "LTR", "mrl": "MRL", "obff": "OBFF", "pcie": "PCIe",
    "pci": "PCI", "pio": "PIO", "pm": "PM", "pme": "PME", "rp": "RP",
    "skp": "SKP", "sos": "SOS", "sriov": "SR-IOV", "t": "T", "tlp": "TLP",
    "tph": "TPH", "us": "µs", "vf": "VF", "vfs": "VFs",
}
# Companion keys rendered in parentheses after their base key, e.g.
# max_link_speed=4 with max_link_speed_name="16.0 GT/s (Gen4)" renders
# as "Max link speed: 4 (16.0 GT/s (Gen4))".
_SUFFIX_FORMATS = {
    "name": lambda v: str(v),
    "bytes": lambda v: f"{v} bytes",
    "us": lambda v: f"{v} µs",
    "hex": lambda v: str(v),
}


def _label(key: str) -> str:
    text = " ".join(_LABEL_TOKENS.get(word, word) for word in key.split("_"))
    return text[:1].upper() + text[1:]


def _format_scalar(value) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if value is None:
        return "(none)"
    return str(value)


def _render_fields(fields: dict, indent: int = 4) -> list:
    """Render a decoded fields dict as indented text lines."""
    lines = []
    pad = " " * indent
    consumed = set()
    for key in fields:
        for suffix in _SUFFIX_FORMATS:
            if key.endswith("_" + suffix) and key[: -(len(suffix) + 1)] in fields:
                consumed.add(key)
    for key, val in fields.items():
        if key in ("value", "value_hex") or key in consumed:
            continue
        label = _label(key)
        if isinstance(val, dict):
            if "value_hex" in val:
                lines.append(f"{pad}{label}: {val['value_hex']}")
            else:
                lines.append(f"{pad}{label}:")
            lines.extend(_render_fields(val, indent + 2))
        elif isinstance(val, list):
            if not val:
                lines.append(f"{pad}{label}: (none)")
            elif all(not isinstance(item, (dict, list)) for item in val):
                joined = ", ".join(_format_scalar(item) for item in val)
                lines.append(f"{pad}{label}: {joined}")
            else:
                lines.append(f"{pad}{label}:")
                for i, item in enumerate(val):
                    if isinstance(item, dict):
                        head = f"{pad}  [{i}]"
                        if "value_hex" in item:
                            head += f" {item['value_hex']}"
                        lines.append(head)
                        lines.extend(_render_fields(item, indent + 4))
                    else:
                        lines.append(f"{pad}  [{i}] {_format_scalar(item)}")
        else:
            text = f"{pad}{label}: {_format_scalar(val)}"
            extras = [
                fmt(fields[f"{key}_{suffix}"])
                for suffix, fmt in _SUFFIX_FORMATS.items()
                if f"{key}_{suffix}" in fields
            ]
            if extras:
                text += f" ({', '.join(extras)})"
            lines.append(text)
    return lines


def print_capabilities(caps: list):
    """Print decoded standard capabilities with their decoded fields."""
    print("\n<Capabilities List>")
    print("Offset  ID   Next  Name")
    print("-" * 41)
    if not caps:
        print("(none)")
        return
    for cap in caps:
        print(f"0x{cap['offset']:02X}   0x{cap['id']:02X}  0x{cap['next_offset']:02X}  {cap['name']}")
        for line in _render_fields(cap["fields"], 4):
            print(line)


def print_extended_capabilities(ext_caps: list):
    """Print decoded Extended Capabilities with their decoded fields."""
    print("\n<Extended Capabilities List>")
    print("Offset  ID      Next   Ver  Name")
    print("-" * 41)
    if not ext_caps:
        print("(none - extended config not available or no extended capabilities)")
        return
    for cap in ext_caps:
        print(
            f"0x{cap['offset']:03X}   0x{cap['id']:04X}  0x{cap['next_offset']:03X}  "
            f"v{cap['version']}   {cap['name']}"
        )
        for line in _render_fields(cap["fields"], 4):
            print(line)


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
        "--json",
        action="store_true",
        help="Output the decoded header and capabilities as JSON "
        "(dump mode only; cannot be combined with -w/--link-disable/--hot-reset/--flr)",
    )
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

    if args.json and (args.w or args.link_disable or args.hot_reset or args.flr):
        parser.error(
            "--json is only available in dump mode; do not combine it with "
            "-w, --link-disable, --hot-reset, or --flr"
        )
        return 2

    success = True
    try:
        no_action = not (args.v or args.w or args.link_disable or args.hot_reset or args.flr)
        if args.v or args.json or no_action:
            cfg = read_config(bdf)
            decoded = decode_config(cfg, bdf)
            if args.json:
                print(json.dumps(decoded, indent=2, ensure_ascii=False))
            else:
                render_header(decoded["header"])
                print_capabilities(decoded["capabilities"])
                print_extended_capabilities(decoded["extended_capabilities"])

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
