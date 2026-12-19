#!/usr/bin/env python3
"""simplePCI - PCI/PCIe Configuration Space 解析與操作工具。

透過 Linux sysfs (/sys/bus/pci/devices/<BDF>/config) 讀取 PCI/PCIe
Configuration Space，印出 Type 0 / Type 1 Header 與標準 / Extended
Capabilities List，並逐項解碼標準 Capabilities（PM、MSI、MSI-X、
VPD、PCIe 等）與 Extended Capabilities（AER、ACS、SR-IOV、Resizable
BAR、Secondary PCIe、DPC、L1 PM Substates、VC、DSN、ATS、PRI、
PASID、PTM、Lane Margining、DOE、IDE 等）的關鍵欄位；解碼結果可
輸出為人類可讀文字或 ``--json`` 結構化 JSON，並附 Link/AER 健康
摘要（降速警告、錯誤判讀）。另提供 sysfs 系統脈絡（driver、IOMMU
group、NUMA、BAR resource）、PCI 拓撲樹、snapshot/diff、watch
輪詢監控，以及 Link Disable、Hot Reset (Secondary Bus Reset)、
Function Level Reset (FLR)、rescan、remove、driver bind/unbind 等
操作（危險操作皆有確認與護欄）。零相依，僅使用 Python 標準庫。

暫存器 offset 與 bit 定義依 PCI Local Bus Specification 與
PCI Express Base Specification。
"""

import argparse
import datetime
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
    0x00: "Null (Reserved)",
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

DEFAULT_SYSFS_ROOT = "/sys/bus/pci/devices"
SNAPSHOT_SCHEMA_VERSION = 1

# Lightweight built-in vendor name table (subset of pci.ids covering
# common NVMe / bridge / NIC vendors). A full pci.ids file, when
# available, overrides and extends this table; see load_pci_ids().
PCI_VENDOR_NAMES = {
    0x1022: "AMD",
    0x1002: "AMD/ATI",
    0x8086: "Intel",
    0x10DE: "NVIDIA",
    0x14E4: "Broadcom",
    0x10B5: "Broadcom/PLX",
    0x15B3: "Mellanox/NVIDIA",
    0x144D: "Samsung Electronics",
    0x1987: "Phison",
    0x1344: "Micron",
    0x1179: "Toshiba",
    0x15B7: "SanDisk",
    0x1C5C: "SK hynix",
    0x11AB: "Marvell",
    0x10EC: "Realtek",
    0x168C: "Qualcomm Atheros",
    0x1969: "Qualcomm Atheros",
    0x17CB: "Qualcomm",
    0x1D0F: "Amazon",
    0x15AD: "VMware",
    0x1AF4: "Red Hat (virtio)",
    0x1B36: "Red Hat (QEMU)",
    0x1234: "QEMU/Bochs",
    0x1E4B: "QEMU",
    0x2646: "Kingston",
    0x1D97: "Silicon Motion",
    0x1E0F: "Kioxia",
    0x15DC: "Lite-On",
    0x1CC1: "Solidigm",
    0x25B5: "Solidigm",
}

PCI_SUBCLASS_NAMES = {
    (0x01, 0x00): "SCSI",
    (0x01, 0x01): "IDE",
    (0x01, 0x06): "SATA",
    (0x01, 0x07): "SAS",
    (0x01, 0x08): "NVM",
    (0x02, 0x00): "Ethernet",
    (0x02, 0x07): "InfiniBand",
    (0x03, 0x00): "VGA",
    (0x03, 0x02): "3D Controller",
    (0x06, 0x00): "Host Bridge",
    (0x06, 0x01): "ISA Bridge",
    (0x06, 0x04): "PCI Bridge",
    (0x06, 0x07): "CardBus Bridge",
    (0x0C, 0x03): "USB Controller",
    (0x0C, 0x04): "Fibre Channel",
    (0x0C, 0x08): "SMBus",
    (0x0C, 0x09): "CANbus",
}

# Bus is 8 bits (00-FF), device/slot is 5 bits (00-1F), function is 3 bits (0-7).
BDF_RE = re.compile(r"^(?:([0-9a-fA-F]{4}):)?([0-9a-fA-F]{2}):([01][0-9a-fA-F])\.([0-7])$")


# ---------------- pci.ids / name lookup ----------------
def parse_pci_ids_text(text: str) -> dict:
    """Parse pci.ids content into {(vendor, device_or_None): name}.

    Vendor lines are ``vvvv  Name`` at column 0; device lines are
    tab-indented ``dddd  Name`` under their vendor. Subsystem and
    class sections are ignored.
    """
    table = {}
    vendor = None
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("C "):  # class section begins; devices end here
            break
        if line.startswith("\t\t"):
            continue  # subsystem entry
        if line.startswith("\t"):
            if vendor is None:
                continue
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and len(parts[0]) == 4:
                try:
                    table[(vendor, int(parts[0], 16))] = parts[1].strip()
                except ValueError:
                    continue
        else:
            parts = line.split(None, 1)
            if len(parts) == 2 and len(parts[0]) == 4:
                try:
                    vendor = int(parts[0], 16)
                except ValueError:
                    vendor = None
                    continue
                table[(vendor, None)] = parts[1].strip()
    return table


def load_pci_ids(path: Optional[str] = None) -> dict:
    """Load a pci.ids file; return {} when none is available.

    Search order: explicit path, $SIMPLEPCI_PCI_IDS, then the usual
    distribution locations. Failures are silent: name lookup falls
    back to the built-in table.
    """
    candidates = []
    if path:
        candidates.append(path)
    env_path = os.environ.get("SIMPLEPCI_PCI_IDS")
    if env_path:
        candidates.append(env_path)
    candidates.extend(
        ["/usr/share/misc/pci.ids", "/usr/share/hwdata/pci.ids", "/usr/share/pci.ids"]
    )
    for candidate in candidates:
        try:
            with open(candidate, "r", encoding="utf-8", errors="replace") as f:
                return parse_pci_ids_text(f.read())
        except OSError:
            continue
    return {}


_PCI_IDS_CACHE = None


def lookup_vendor_name(vendor_id: int, pci_ids: Optional[dict] = None) -> str:
    if pci_ids and (vendor_id, None) in pci_ids:
        return pci_ids[(vendor_id, None)]
    return PCI_VENDOR_NAMES.get(vendor_id, f"Unknown vendor (0x{vendor_id:04X})")


def lookup_device_name(
    vendor_id: int, device_id: int, pci_ids: Optional[dict] = None
) -> Optional[str]:
    if pci_ids and (vendor_id, device_id) in pci_ids:
        return pci_ids[(vendor_id, device_id)]
    return None


def _default_pci_ids() -> dict:
    global _PCI_IDS_CACHE
    if _PCI_IDS_CACHE is None:
        _PCI_IDS_CACHE = load_pci_ids()
    return _PCI_IDS_CACHE


# ---------------- sysfs helpers ----------------
def normalize_bdf(bdf: str) -> str:
    """Validate a BDF string and return canonical dddd:bb:ss.f form."""
    match = BDF_RE.match(bdf.strip())
    if not match:
        raise ValueError(f"Invalid BDF '{bdf}' (expected [DDDD:]BB:SS.F, e.g. 03:00.0)")
    domain = (match.group(1) or "0000").lower()
    return f"{domain}:{match.group(2).lower()}:{match.group(3).lower()}.{match.group(4)}"


def device_sysfs_path(bdf: str, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> str:
    return os.path.join(sysfs_root, normalize_bdf(bdf))


def bdf_to_sysfs(bdf: str, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> str:
    return os.path.join(device_sysfs_path(bdf, sysfs_root), "config")


def read_config(
    bdf: str, size: int = PCI_CONFIG_SIZE_EXT, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> bytes:
    """Read up to ``size`` bytes of config space from sysfs.

    Raises FileNotFoundError / PermissionError / ValueError on failure;
    callers decide how to report and exit. A short read (e.g. an
    unprivileged read that only yields the first 256 bytes) is not an
    error here as long as the 64-byte header is present; use
    read_config_detailed() to surface truncation warnings.
    """
    path = bdf_to_sysfs(bdf, sysfs_root)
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


def read_config_detailed(
    bdf: str, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> tuple:
    """Read config space, degrading gracefully on permission limits.

    Returns (data, warnings). If the full 4096-byte read is denied or
    short, falls back to 256 bytes and records a warning so callers
    can tell the user that Extended Capabilities may be missing
    instead of silently presenting an incomplete decode.
    """
    warnings = []
    try:
        data = read_config(bdf, PCI_CONFIG_SIZE_EXT, sysfs_root)
    except PermissionError:
        data = read_config(bdf, PCI_CONFIG_SIZE_STD, sysfs_root)
        warnings.append(
            "Extended config space (0x100+) not readable without privileges; "
            "showing the first 256 bytes only. Re-run with sudo for a full decode."
        )
        return data, warnings
    if len(data) < PCI_CONFIG_SIZE_EXT:
        warnings.append(
            f"Config space read returned {len(data)} of {PCI_CONFIG_SIZE_EXT} bytes; "
            "Extended Capabilities may be missing (try sudo)."
        )
    return data, warnings


def read_sysfs_text(path: str) -> Optional[str]:
    """Read a sysfs attribute as stripped text; None when unavailable."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return None


def write_sysfs_text(path: str, value: str) -> None:
    """Write a sysfs attribute. Raises OSError on failure."""
    with open(path, "w", encoding="utf-8") as f:
        f.write(value)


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


def read_field(
    bdf: str, offset: int, size: int = 4, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> int:
    """Read a 1/2/4-byte little-endian field from config space."""
    _validate_access(offset, size)
    path = bdf_to_sysfs(bdf, sysfs_root)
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


def write_field(
    bdf: str, offset: int, value: int, size: int = 4, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> int:
    """Write a 1/2/4-byte field, read it back, and return the read-back value.

    A read-back mismatch is reported as a warning: read-only or reserved
    bits legitimately ignore writes, so a mismatch does not by itself
    mean the write failed.
    """
    _validate_access(offset, size, value)
    path = bdf_to_sysfs(bdf, sysfs_root)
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
        if cap_id in (0x0000, 0xFFFF) or header == 0xFFFFFFFF:
            # 0x0000: no extended capabilities. 0xFFFF / all-ones: the
            # function is not responding (e.g. removed mid-read); stop
            # instead of inventing capabilities from 0xFF filler.
            break
        version = (header >> 16) & 0xF
        # Next Capability Offset occupies bits 31:20; the low two
        # bits of the byte offset are implicitly zero, so mask them
        # off once and report the same value we actually walk to.
        next_off = ((header >> 20) & 0xFFF) & ~0x3
        caps.append((offset, cap_id, next_off, version))
        if next_off == 0:
            break
        offset = next_off
    return caps


def find_pcie_cap_from_cfg(cfg: bytes) -> Optional[int]:
    """Return the PCI Express Capability offset in a config snapshot, or None."""
    for ofs, capid, _nxt in walk_capabilities(cfg):
        if capid == PCIE_CAP_ID:  # PCI Express Capability
            return ofs
    return None


def find_pcie_cap(bdf: str, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> Optional[int]:
    cfg = read_config(bdf, PCI_CONFIG_SIZE_STD, sysfs_root)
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


def _cap_u8(cfg: bytes, cap_offset: int, rel: int, cap_end: int) -> Optional[int]:
    """Read an 8-bit register at cap_offset+rel, bounded by cap_end."""
    if cap_offset + rel + 1 <= cap_end:
        return _u8(cfg, cap_offset + rel)
    return None


def _cap_bytes(cfg: bytes, cap_offset: int, rel: int, length: int, cap_end: int) -> bytes:
    """Read up to ``length`` raw bytes at cap_offset+rel, bounded by cap_end."""
    start = cap_offset + rel
    end = min(start + length, cap_end, len(cfg))
    if start >= end:
        return b""
    return cfg[start:end]


def _raw_dwords(cfg: bytes, offset: int, cap_end: int, start_rel: int = 0x04) -> list:
    """Raw dword dump of a capability body (fallback decode)."""
    dwords = []
    rel = start_rel
    while offset + rel + 4 <= cap_end:
        val = _u32(cfg, offset + rel)
        if val is None:
            break
        dwords.append(
            {"offset": rel, "offset_hex": f"0x{rel:02X}", "value": val, "value_hex": f"0x{val:08X}"}
        )
        rel += 4
    return dwords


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
                    link_speed_name(enc) for enc in range(1, 7) if _bit(linkcap2, enc)
                ],
                crosslink_supported=_bit(linkcap2, 8),
                lower_skp_os_generation_supported_speeds=[
                    link_speed_name(enc)
                    for enc in range(1, 7)
                    if _bit(linkcap2, 15 + enc)
                ],
                lower_skp_os_reception_supported_speeds=[
                    link_speed_name(enc)
                    for enc in range(1, 7)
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
                equalization_32gts_complete=_bit(linkstatus2, 11),
                equalization_32gts_phase_1_successful=_bit(linkstatus2, 12),
                equalization_32gts_phase_2_successful=_bit(linkstatus2, 13),
                equalization_32gts_phase_3_successful=_bit(linkstatus2, 14),
                link_equalization_request_32gts=_bit(linkstatus2, 15),
            )
        if slot_implemented:
            slotcap2 = _cap_u32(cfg, offset, PCIE_SLOT_CAP2_OFF, cap_end)
            if slotcap2 is not None:
                fields["slot_capabilities_2"] = _reg(
                    slotcap2, 4,
                    in_band_pd_disable_supported=_bit(slotcap2, 0),
                )
    return fields


# ---------------- Standard Capability decoders ----------------
# Each decoder takes (cfg, offset, cap_end, ctx) and returns a fields
# dict, mirroring the Extended Capability decoder contract. ctx
# carries "header_type". All reads are bounded by cap_end.
PM_POWER_STATE_NAMES = {0: "D0", 1: "D1", 2: "D2", 3: "D3hot"}
PM_PME_SUPPORT_STATES = [(11, "D0"), (12, "D1"), (13, "D2"), (14, "D3hot"), (15, "D3cold")]


def decode_pm(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Power Management (0x01): PMC / PMCSR / PMCSR_BSE / Data."""
    fields = {}
    pmc = _cap_u16(cfg, offset, 0x02, cap_end)
    if pmc is not None:
        fields["power_management_capabilities"] = _reg(
            pmc, 2,
            version=_bits(pmc, 2, 0),
            pme_clock=_bit(pmc, 3),
            device_specific_initialization=_bit(pmc, 5),
            aux_current=_bits(pmc, 8, 6),
            aux_current_ma=[0, 55, 100, 160, 220, 270, 320, 375][_bits(pmc, 8, 6)],
            d1_support=_bit(pmc, 9),
            d2_support=_bit(pmc, 10),
            pme_support_states=[
                name for bit, name in PM_PME_SUPPORT_STATES if _bit(pmc, bit)
            ],
        )
    pmcsr = _cap_u16(cfg, offset, 0x04, cap_end)
    if pmcsr is not None:
        state = _bits(pmcsr, 1, 0)
        fields["power_management_control_status"] = _reg(
            pmcsr, 2,
            power_state=state,
            power_state_name=PM_POWER_STATE_NAMES[state],
            no_soft_reset=_bit(pmcsr, 3),
            pme_enable=_bit(pmcsr, 8),
            data_select=_bits(pmcsr, 12, 9),
            data_scale=_bits(pmcsr, 14, 13),
            pme_status=_bit(pmcsr, 15),
        )
    bse = _cap_u8(cfg, offset, 0x06, cap_end)
    if bse is not None:
        fields["pmcsr_bridge_support_extension"] = _reg(
            bse, 1,
            b2_b3_support_for_d3hot=_bit(bse, 6),
            bus_power_clock_control_enable=_bit(bse, 7),
        )
    data = _cap_u8(cfg, offset, 0x07, cap_end)
    if data is not None:
        fields["data"] = data
    return fields


def decode_vpd(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Vital Product Data (0x03): address/flag register + data dword.

    The data dword only holds meaningful VPD after software writes an
    address and polls the flag bit; this decode reports the current
    register contents without performing that handshake.
    """
    fields = {}
    addr = _cap_u16(cfg, offset, 0x02, cap_end)
    if addr is not None:
        fields["vpd_address"] = _reg(
            addr, 2,
            address=addr & 0x7FFF,
            flag=_bit(addr, 15),
        )
    data = _cap_u32(cfg, offset, 0x04, cap_end)
    if data is not None:
        fields["vpd_data"] = _reg(data, 4)
    return fields


def decode_msi(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """MSI (0x05). Register layout depends on the 64-bit and
    per-vector-masking capability bits in Message Control."""
    fields = {}
    ctl = _cap_u16(cfg, offset, 0x02, cap_end)
    if ctl is None:
        return fields
    mmc = _bits(ctl, 3, 1)
    mme = _bits(ctl, 6, 4)
    is_64 = _bit(ctl, 7)
    pvm = _bit(ctl, 8)
    fields["message_control"] = _reg(
        ctl, 2,
        msi_enable=_bit(ctl, 0),
        multiple_message_capable=mmc,
        multiple_message_capable_count=1 << mmc,
        multiple_message_enable=mme,
        multiple_message_enable_count=1 << mme,
        address_64_bit_capable=is_64,
        per_vector_masking_capable=pvm,
        extended_message_data_capable=_bit(ctl, 9),
        extended_message_data_enable=_bit(ctl, 10),
    )
    addr_lo = _cap_u32(cfg, offset, 0x04, cap_end)
    if addr_lo is not None:
        fields["message_address"] = _reg(addr_lo, 4, address=addr_lo & 0xFFFFFFFC)
    rel = 0x08
    if is_64:
        addr_hi = _cap_u32(cfg, offset, 0x08, cap_end)
        if addr_hi is not None:
            fields["message_upper_address"] = _reg(addr_hi, 4)
            if addr_lo is not None:
                full = (addr_hi << 32) | (addr_lo & 0xFFFFFFFC)
                fields["message_address_full"] = full
                fields["message_address_full_hex"] = f"0x{full:016X}"
        rel = 0x0C
    if _bit(ctl, 9):
        # Extended Message Data capable: the data register is 32-bit
        # (low 16 bits are the classic Message Data).
        data32 = _cap_u32(cfg, offset, rel, cap_end)
        if data32 is not None:
            fields["message_data"] = _reg(
                data32, 4,
                data=_bits(data32, 15, 0),
                extended_data=_bits(data32, 31, 16),
            )
    else:
        data = _cap_u16(cfg, offset, rel, cap_end)
        if data is not None:
            fields["message_data"] = _reg(data, 2)
    if pvm:
        mask = _cap_u32(cfg, offset, rel + 4, cap_end)
        if mask is not None:
            fields["mask_bits"] = _reg(
                mask, 4, masked_vectors=[i for i in range(32) if mask & (1 << i)]
            )
        pending = _cap_u32(cfg, offset, rel + 8, cap_end)
        if pending is not None:
            fields["pending_bits"] = _reg(
                pending, 4, pending_vectors=[i for i in range(32) if pending & (1 << i)]
            )
    return fields


def decode_msix(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """MSI-X (0x11): Message Control, Table Offset/BIR, PBA Offset/BIR."""
    fields = {}
    ctl = _cap_u16(cfg, offset, 0x02, cap_end)
    if ctl is not None:
        fields["message_control"] = _reg(
            ctl, 2,
            table_size=_bits(ctl, 10, 0) + 1,
            function_mask=_bit(ctl, 14),
            msix_enable=_bit(ctl, 15),
        )
    table = _cap_u32(cfg, offset, 0x04, cap_end)
    if table is not None:
        fields["table_offset_bir"] = _reg(
            table, 4,
            bir=_bits(table, 2, 0),
            table_offset_bytes=table & 0xFFFFFFF8,
        )
    pba = _cap_u32(cfg, offset, 0x08, cap_end)
    if pba is not None:
        fields["pba_offset_bir"] = _reg(
            pba, 4,
            bir=_bits(pba, 2, 0),
            pba_offset_bytes=pba & 0xFFFFFFF8,
        )
    return fields


def decode_bridge_subsystem(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """PCI Bridge Subsystem Vendor ID (0x0D)."""
    fields = {}
    ssvid = _cap_u16(cfg, offset, 0x04, cap_end)
    if ssvid is not None:
        fields["subsystem_vendor_id"] = ssvid
        fields["subsystem_vendor_id_hex"] = f"0x{ssvid:04X}"
        fields["subsystem_vendor_name"] = lookup_vendor_name(ssvid, _default_pci_ids())
    ssid = _cap_u16(cfg, offset, 0x06, cap_end)
    if ssid is not None:
        fields["subsystem_id"] = ssid
        fields["subsystem_id_hex"] = f"0x{ssid:04X}"
    return fields


def decode_af(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """PCI Advanced Features (0x13): Capabilities / Control / Status bytes."""
    fields = {}
    cap = _cap_u8(cfg, offset, 0x02, cap_end)
    if cap is not None:
        fields["af_capabilities"] = _reg(
            cap, 1,
            transaction_pending_supported=_bit(cap, 0),
            flr_supported=_bit(cap, 1),
        )
    ctl = _cap_u8(cfg, offset, 0x03, cap_end)
    if ctl is not None:
        fields["af_control"] = _reg(ctl, 1, initiate_flr=_bit(ctl, 0))
    status = _cap_u8(cfg, offset, 0x04, cap_end)
    if status is not None:
        fields["af_status"] = _reg(status, 1, transaction_pending=_bit(status, 0))
    return fields


def decode_vendor_specific(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Vendor Specific (0x09): length byte + opaque payload."""
    fields = {}
    length = _cap_u8(cfg, offset, 0x02, cap_end)
    if length is not None:
        fields["length"] = length
        payload = _cap_bytes(cfg, offset, 0x03, max(length - 3, 0), cap_end)
        if payload:
            fields["payload_hex"] = payload.hex()
    return fields


def decode_agp(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """AGP (0x02): Status / Command dwords (rate in bits 3:0)."""
    fields = {}
    status = _cap_u32(cfg, offset, 0x04, cap_end)
    if status is not None:
        fields["agp_status"] = _reg(
            status, 4,
            rate=_bits(status, 3, 0),
            fast_write=_bit(status, 4),
            addressing_64bit=_bit(status, 5),
            side_band_addressing=_bit(status, 9),
            request_queue_depth=_bits(status, 31, 24),
        )
    command = _cap_u32(cfg, offset, 0x08, cap_end)
    if command is not None:
        fields["agp_command"] = _reg(
            command, 4,
            rate=_bits(command, 3, 0),
            fast_write_enable=_bit(command, 4),
            agp_enable=_bit(command, 8),
            side_band_addressing_enable=_bit(command, 9),
            request_queue_depth=_bits(command, 31, 24),
        )
    return fields


def decode_pcix(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """PCI-X (0x07): Command (16-bit at +2) / Status (32-bit at +4)."""
    fields = {}
    command = _cap_u16(cfg, offset, 0x02, cap_end)
    if command is not None:
        fields["pcix_command"] = _reg(
            command, 2,
            data_parity_error_recovery_enable=_bit(command, 0),
            enable_relaxed_ordering=_bit(command, 1),
            max_memory_read_byte_count=_bits(command, 3, 2),
            max_outstanding_split_transactions=_bits(command, 6, 4),
        )
    status = _cap_u32(cfg, offset, 0x04, cap_end)
    if status is not None:
        fields["pcix_status"] = _reg(
            status, 4,
            function_number=_bits(status, 2, 0),
            device_number=_bits(status, 7, 3),
            bus_number=_bits(status, 15, 8),
            device_64bit=_bit(status, 16),
            capable_133mhz=_bit(status, 17),
            split_completion_discarded=_bit(status, 18),
            unexpected_split_completion=_bit(status, 19),
            device_complexity=_bit(status, 20),
            designed_max_memory_read_byte_count=_bits(status, 22, 21),
            designed_max_outstanding_split_transactions=_bits(status, 25, 23),
            designed_max_cumulative_read_size=_bits(status, 28, 26),
            received_split_completion_error_message=_bit(status, 29),
        )
    return fields


def decode_slot_id(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Slot Identification (0x04): Expansion Slot Register + Chassis Number."""
    fields = {}
    esr = _cap_u8(cfg, offset, 0x02, cap_end)
    if esr is not None:
        fields["expansion_slot_register"] = _reg(
            esr, 1,
            number_of_expansion_slots=_bits(esr, 4, 0),
            first_in_chassis=_bit(esr, 5),
        )
    chassis = _cap_u8(cfg, offset, 0x03, cap_end)
    if chassis is not None:
        fields["chassis_number"] = chassis
    return fields


def decode_debug_port(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Debug Port (0x0A): BAR indicator + offset dword."""
    fields = {}
    val = _cap_u32(cfg, offset, 0x04, cap_end)
    if val is not None:
        fields["debug_port"] = _reg(
            val, 4,
            bir=_bits(val, 2, 0),
            offset_bytes=val & 0xFFFFFFF8,
        )
    return fields


HT_SUBTYPE_NAMES = {
    0: "Slave/Primary Interface",
    1: "Host/Secondary Interface",
    2: "Switch",
    3: "Interrupt Discovery and Configuration",
    4: "Revision ID",
    5: "Unit ID Clumping",
    6: "Extended Configuration Space Access",
    7: "Address Mapping",
    8: "MSI Mapping",
    9: "Direct Route",
    10: "VC Set",
    11: "Retry Mode",
    12: "x86 Encoding",
    13: "Gen3",
    14: "Function Extension",
    15: "Power Management",
}


def decode_hypertransport(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """HyperTransport (0x08): subtype in Command bits 15:11 + raw body."""
    fields = {}
    command = _cap_u16(cfg, offset, 0x02, cap_end)
    if command is not None:
        subtype = _bits(command, 15, 11)
        fields["ht_command"] = _reg(
            command, 2,
            subtype=subtype,
            subtype_name=HT_SUBTYPE_NAMES.get(subtype, f"Unknown ({subtype})"),
        )
    dwords = _raw_dwords(cfg, offset, cap_end)
    if dwords:
        fields["raw_dwords"] = dwords
    return fields


def decode_sata(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """SATA Data/Index Configuration (0x12)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x02, cap_end)
    if cap is not None:
        fields["sata_capabilities"] = _reg(
            cap, 2,
            minor_revision=_bits(cap, 3, 0),
            major_revision=_bits(cap, 7, 4),
            bar_location=_bits(cap, 11, 8),
        )
    for rel, key in ((0x04, "sata_cr0"), (0x08, "sata_cr1")):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is not None:
            fields[key] = _reg(val, 4)
    return fields


def decode_ea(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Enhanced Allocation (0x14): EA Capabilities/Control + entries.

    Each entry starts with a header dword (Entry Size in dwords-1 at
    bits 2:0, BEI at bits 7:3, Primary/Secondary/Writable/Enabled at
    bits 8/9/10/11) followed by base/limit address dwords. Entry
    walking is bounded by cap_end and by the declared entry count.
    """
    fields = {}
    cap = _cap_u16(cfg, offset, 0x02, cap_end)
    count = 0
    if cap is not None:
        count = _bits(cap, 5, 0)
        fields["ea_capabilities"] = _reg(cap, 2, number_of_ea_entries=count)
    ctl = _cap_u16(cfg, offset, 0x04, cap_end)
    if ctl is not None:
        fields["ea_control"] = _reg(ctl, 2, enable=_bit(ctl, 0))
    entries = []
    rel = 0x08
    for _ in range(min(count, 32)):
        header = _cap_u32(cfg, offset, rel, cap_end)
        if header is None:
            break
        size_dw = _bits(header, 2, 0) + 1
        entry = {
            "offset": rel,
            "header": _reg(
                header, 4,
                entry_size_dwords=size_dw,
                bei=_bits(header, 7, 3),
                primary=_bit(header, 8),
                secondary=_bit(header, 9),
                writable=_bit(header, 10),
                enabled=_bit(header, 11),
                max_offset=_bits(header, 31, 12) << 12,
            ),
            "address_dwords": [],
        }
        for i in range(1, size_dw):
            val = _cap_u32(cfg, offset, rel + i * 4, cap_end)
            if val is None:
                break
            entry["address_dwords"].append(f"0x{val:08X}")
        entries.append(entry)
        rel += size_dw * 4
    if entries:
        fields["entries"] = entries
    return fields


def decode_fpb(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Flattening Portal Bridge (0x15): Capabilities/Control + vector regs."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["fpb_capabilities"] = _reg(
            cap, 4,
            vector_count=_bits(cap, 4, 0),
            pasid_support=_bit(cap, 5),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["fpb_control"] = _reg(ctl, 4, fpb_enable=_bit(ctl, 0))
    for rel, key in (
        (0x0C, "vector_access_control"),
        (0x10, "vector_access_data"),
        (0x14, "vector_capability_1"),
        (0x18, "vector_capability_2"),
    ):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is not None:
            fields[key] = _reg(val, 4)
    return fields


def decode_generic_standard(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Fallback for standard caps without a field-level decoder:
    expose the raw body dwords so nothing is silently dropped."""
    dwords = _raw_dwords(cfg, offset, cap_end, start_rel=0x02)
    return {"raw_dwords": dwords} if dwords else {}


STANDARD_CAP_DECODERS = {
    0x01: decode_pm,
    0x02: decode_agp,
    0x03: decode_vpd,
    0x04: decode_slot_id,
    0x05: decode_msi,
    0x07: decode_pcix,
    0x08: decode_hypertransport,
    0x09: decode_vendor_specific,
    0x0A: decode_debug_port,
    0x0D: decode_bridge_subsystem,
    0x11: decode_msix,
    0x12: decode_sata,
    0x13: decode_af,
    0x14: decode_ea,
    0x15: decode_fpb,
}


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
    fields["summary"] = summarize_aer_fields(
        uncor_status or 0,
        uncor_mask or 0,
        uncor_severity or 0,
        cor_status or 0,
        cor_mask or 0,
        adv_ctl or 0,
        root_status or 0,
    )
    return fields


def summarize_aer_fields(
    uncor_status: int,
    uncor_mask: int,
    uncor_severity: int,
    cor_status: int,
    cor_mask: int,
    adv_ctl: int,
    root_status: int,
) -> dict:
    """Judge the current AER error state from the status/mask/severity
    registers. "Active" errors are latched in Status and not masked;
    fatal classification comes from the Severity register."""
    active_uncor = uncor_status & ~uncor_mask
    active_cor = cor_status & ~cor_mask
    fatal = active_uncor & uncor_severity
    nonfatal = active_uncor & ~uncor_severity
    if fatal:
        severity = "fatal"
    elif nonfatal:
        severity = "non-fatal"
    elif active_cor:
        severity = "correctable"
    else:
        severity = "none"
    first_pointer = _bits(adv_ctl, 4, 0)
    return {
        "errors_present": bool(uncor_status or cor_status),
        "active_errors_present": bool(active_uncor or active_cor),
        "severity": severity,
        "uncorrectable_errors": _error_names(uncor_status, AER_UNCORRECTABLE_ERROR_BITS),
        "active_uncorrectable_errors": _error_names(
            active_uncor, AER_UNCORRECTABLE_ERROR_BITS
        ),
        "fatal_errors": _error_names(fatal, AER_UNCORRECTABLE_ERROR_BITS),
        "nonfatal_errors": _error_names(nonfatal, AER_UNCORRECTABLE_ERROR_BITS),
        "correctable_errors": _error_names(cor_status, AER_CORRECTABLE_ERROR_BITS),
        "active_correctable_errors": _error_names(active_cor, AER_CORRECTABLE_ERROR_BITS),
        "masked_uncorrectable_errors": _error_names(
            uncor_status & uncor_mask, AER_UNCORRECTABLE_ERROR_BITS
        ),
        "first_error_pointer": first_pointer,
        "first_error_name": (
            AER_UNCORRECTABLE_ERROR_BITS.get(first_pointer)
            if uncor_status & (1 << first_pointer)
            else None
        ),
        "root_error_flags": _error_names(root_status & 0x7F, AER_ROOT_STATUS_BITS),
    }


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
    i = 0
    while i < 6:
        bar = _cap_u32(cfg, offset, 0x24 + i * 4, cap_end)
        if bar is None:
            break
        # VF BARs follow the same 64-bit pairing rule as header BARs.
        if not (bar & 0x1) and ((bar >> 1) & 0x3) == 0x2 and i + 1 < 6:
            high = _cap_u32(cfg, offset, 0x24 + (i + 1) * 4, cap_end)
            if high is not None:
                address = (high << 32) | (bar & 0xFFFFFFF0)
                vf_bars.append(
                    {
                        "index": i,
                        "value": address,
                        "value_hex": f"0x{address:016X}",
                        "kind": decode_bar(bar),
                        "prefetchable": bool(bar & 0x8),
                        "address": address,
                        "address_hex": f"0x{address:016X}",
                        "raw_low": bar,
                        "raw_high": high,
                    }
                )
                i += 2
                continue
        vf_bars.append(
            {
                "index": i,
                "value": bar,
                "value_hex": f"0x{bar:08X}",
                "kind": decode_bar(bar),
                "prefetchable": bool(bar & 0x8) and not (bar & 0x1),
                "address": (bar & 0xFFFFFFFC) if (bar & 0x1) else (bar & 0xFFFFFFF0),
            }
        )
        i += 1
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
    """Resizable BAR (0x0015). See _decode_rebar_like for the layout:
    one Capability/Control dword pair per BAR, supported-size mask
    bit (12 + n) and Control BAR Size value n both mean 2^(20 + n)
    bytes."""
    return _decode_rebar_like(cfg, offset, cap_end, vf=False)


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


def decode_vc(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Virtual Channel (0x0002) / VC2 (0x0009): port VC registers plus
    one VC Resource Capability/Control/Status triple per VC."""
    fields = {}
    cap1 = _cap_u32(cfg, offset, 0x04, cap_end)
    vc_count = 1
    if cap1 is not None:
        vc_count = _bits(cap1, 2, 0) + 1
        fields["port_vc_capability_1"] = _reg(
            cap1, 4,
            extended_vc_count=_bits(cap1, 2, 0),
            low_priority_extended_vc_count=_bits(cap1, 6, 4),
            reference_clock=_bits(cap1, 9, 8),
            port_arbitration_table_entry_size=_bits(cap1, 13, 10),
        )
    cap2 = _cap_u32(cfg, offset, 0x08, cap_end)
    if cap2 is not None:
        fields["port_vc_capability_2"] = _reg(
            cap2, 4,
            vc_arbitration_capability=_bits(cap2, 7, 0),
            vc_arbitration_table_offset=_bits(cap2, 31, 8) << 4,
        )
    ctl = _cap_u16(cfg, offset, 0x0C, cap_end)
    if ctl is not None:
        fields["port_vc_control"] = _reg(
            ctl, 2,
            load_vc_arbitration_table=_bit(ctl, 0),
            vc_arbitration_select=_bits(ctl, 3, 1),
        )
    status = _cap_u16(cfg, offset, 0x0E, cap_end)
    if status is not None:
        fields["port_vc_status"] = _reg(
            status, 2, vc_arbitration_table_status=_bit(status, 0)
        )
    resources = []
    for i in range(min(vc_count, 8)):
        rel = 0x10 + i * 0x0C
        rcap = _cap_u32(cfg, offset, rel, cap_end)
        rctl = _cap_u32(cfg, offset, rel + 4, cap_end)
        rstatus = _cap_u32(cfg, offset, rel + 8, cap_end)
        if rcap is None:
            break
        entry = {"vc": i, "capability": _reg(rcap, 4)}
        if rctl is not None:
            entry["control"] = _reg(
                rctl, 4,
                tc_vc_map=_bits(rctl, 7, 0),
                tc_vc_map_tcs=[t for t in range(8) if rctl & (1 << t)],
                load_vc_arbitration_table=_bit(rctl, 16),
                vc_enable=_bit(rctl, 31),
            )
        if rstatus is not None:
            entry["status"] = _reg(
                rstatus, 4,
                vc_negotiation_pending=_bit(rstatus, 1),
                vc_arbitration_table_status=_bit(rstatus, 0),
            )
        resources.append(entry)
    if resources:
        fields["vc_resources"] = resources
    return fields


def decode_dsn(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Device Serial Number (0x0003): 64-bit EUI-64 at +4/+8."""
    fields = {}
    lo = _cap_u32(cfg, offset, 0x04, cap_end)
    hi = _cap_u32(cfg, offset, 0x08, cap_end)
    if lo is not None and hi is not None:
        serial = (hi << 32) | lo
        fields["serial_number"] = serial
        fields["serial_number_hex"] = f"0x{serial:016X}"
        fields["serial_number_eui64"] = "-".join(
            f"{(serial >> (8 * i)) & 0xFF:02X}" for i in range(7, -1, -1)
        )
    return fields


def decode_power_budget(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Power Budgeting (0x0004): Data Select byte + Data dword.

    The Data register content depends on the current Data Select
    value programmed by software; this decode reports the registers
    as found, without changing Data Select.
    """
    fields = {}
    select = _cap_u8(cfg, offset, 0x04, cap_end)
    if select is not None:
        fields["data_select"] = select
    data = _cap_u32(cfg, offset, 0x08, cap_end)
    if data is not None:
        base_power = _bits(data, 7, 0)
        scale = _bits(data, 9, 8)
        fields["data"] = _reg(
            data, 4,
            base_power=base_power,
            data_scale=scale,
            base_power_watts=base_power * (10 ** (scale - 3)),
            pm_sub_state=_bits(data, 12, 10),
            pm_state=_bits(data, 14, 13),
            pm_state_name=PM_POWER_STATE_NAMES.get(_bits(data, 14, 13), "D3cold"),
            type=_bits(data, 16, 15),
            power_rail=_bits(data, 19, 17),
        )
    return fields


def decode_rcld(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Root Complex Link Declaration (0x0005): link entries."""
    fields = {}
    entries = []
    rel = 0x04
    for _ in range(16):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is None:
            break
        entries.append(
            {
                "offset": rel,
                "value": val,
                "value_hex": f"0x{val:08X}",
                "entry_type": _bits(val, 3, 0),
                "entry_size": _bits(val, 6, 4),
                "target_bus": _bits(val, 15, 8),
            }
        )
        size = _bits(val, 6, 4)
        if size == 0:
            break
        rel += size * 4
    if entries:
        fields["entries"] = entries
    return fields


def decode_rcilc(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Root Complex Internal Link Control (0x0006): per-link
    Control/Status dwords starting at +4."""
    fields = {}
    links = []
    rel = 0x04
    for i in range(16):
        ctl = _cap_u32(cfg, offset, rel, cap_end)
        if ctl is None:
            break
        entry = {"link": i, "control": _reg(ctl, 4, link_enable=_bit(ctl, 0))}
        status = _cap_u32(cfg, offset, rel + 4, cap_end)
        if status is not None:
            entry["status"] = _reg(status, 4, link_active=_bit(status, 0))
        links.append(entry)
        rel += 8
    if links:
        fields["links"] = links
    return fields


def decode_rcecea(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Root Complex Event Collector Endpoint Association (0x0007)."""
    fields = {}
    bitmap = _cap_u32(cfg, offset, 0x04, cap_end)
    if bitmap is not None:
        fields["endpoint_association_bitmap"] = _reg(
            bitmap, 4,
            associated_buses=[b for b in range(32) if bitmap & (1 << b)],
        )
    return fields


def decode_mfvc(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Multi-Function Virtual Channel (0x0008): port MFVC registers."""
    fields = {}
    cap1 = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap1 is not None:
        fields["port_mfvc_capability_1"] = _reg(
            cap1, 4,
            extended_vc_count=_bits(cap1, 2, 0),
            function_groups_capable=_bit(cap1, 3),
        )
    for rel, key in (
        (0x08, "port_mfvc_capability_2"),
        (0x0C, "port_mfvc_control"),
        (0x10, "port_mfvc_status"),
    ):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is not None:
            fields[key] = _reg(val, 4)
    return fields


def decode_rcrb(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Root Complex Register Block (0x000A)."""
    fields = {}
    vendor = _cap_u16(cfg, offset, 0x04, cap_end)
    if vendor is not None:
        fields["vendor_id"] = vendor
        fields["vendor_id_hex"] = f"0x{vendor:04X}"
        fields["vendor_name"] = lookup_vendor_name(vendor, _default_pci_ids())
    device = _cap_u16(cfg, offset, 0x06, cap_end)
    if device is not None:
        fields["device_id"] = device
        fields["device_id_hex"] = f"0x{device:04X}"
    base = _cap_u32(cfg, offset, 0x08, cap_end)
    if base is not None:
        fields["rcrb_base_address"] = _reg(
            base, 4,
            base_address=base & 0xFFFFF000,
            base_address_hex=f"0x{base & 0xFFFFF000:08X}",
        )
    return fields


def decode_vsec(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Vendor-Specific Extended Capability (0x000B) / DVSEC (0x0023):
    header dword (Vendor ID / Revision / Length) + ID + payload."""
    fields = {}
    header = _cap_u32(cfg, offset, 0x04, cap_end)
    length = 0
    if header is not None:
        length = _bits(header, 31, 20)
        vendor = _bits(header, 15, 0)
        fields["header"] = _reg(
            header, 4,
            vendor_id=vendor,
            vendor_id_hex=f"0x{vendor:04X}",
            vendor_name=lookup_vendor_name(vendor, _default_pci_ids()),
            revision=_bits(header, 19, 16),
            length=length,
        )
    vsec_id = _cap_u16(cfg, offset, 0x08, cap_end)
    if vsec_id is not None:
        fields["vsec_id"] = vsec_id
        fields["vsec_id_hex"] = f"0x{vsec_id:04X}"
    if length > 0x0C:
        payload = _cap_bytes(cfg, offset, 0x0C, length - 0x0C, cap_end)
        if payload:
            fields["payload_hex"] = payload.hex()
    return fields


def decode_ari(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Alternative Routing-ID Interpretation (0x000E)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["ari_capability"] = _reg(
            cap, 2,
            mfvc_function_groups_capable=_bit(cap, 0),
            acs_function_groups_capable=_bit(cap, 1),
            next_function_number=_bits(cap, 15, 8),
        )
    ctl = _cap_u16(cfg, offset, 0x06, cap_end)
    if ctl is not None:
        fields["ari_control"] = _reg(
            ctl, 2,
            mfvc_function_groups_enable=_bit(ctl, 0),
            acs_function_groups_enable=_bit(ctl, 1),
            function_group=_bits(ctl, 6, 4),
        )
    return fields


def decode_ats(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Address Translation Services (0x000F)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["ats_capability"] = _reg(
            cap, 2, invalidate_queue_depth=_bits(cap, 4, 0)
        )
    ctl = _cap_u16(cfg, offset, 0x06, cap_end)
    if ctl is not None:
        stu = _bits(ctl, 4, 0)
        fields["ats_control"] = _reg(
            ctl, 2,
            smallest_translation_unit=stu,
            smallest_translation_unit_bytes=1 << (12 + stu),
            enable=_bit(ctl, 15),
        )
    return fields


def decode_mriov(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Multi-Root I/O Virtualization (0x0011): capability/control/status
    registers (field-level decode follows the SR-IOV-like layout of
    the MR-IOV Capability/Control/Status dwords)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["mriov_capability"] = _reg(cap, 4)
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["mriov_control"] = _reg(
            ctl, 4,
            mr_enable=_bit(ctl, 0),
            mr_migration_enable=_bit(ctl, 1),
        )
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["mriov_status"] = _reg(status, 4, mr_migration_status=_bit(status, 0))
    dwords = _raw_dwords(cfg, offset, cap_end, start_rel=0x10)
    if dwords:
        fields["raw_dwords"] = dwords
    return fields


def decode_multicast(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Multicast (0x0012)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["multicast_capability"] = _reg(
            cap, 2,
            max_multicast_group=_bits(cap, 5, 0),
            multicast_window_size_requested=_bits(cap, 11, 6),
            mc_ecrc_regeneration_supported=_bit(cap, 12),
            mc_ecrc_check_supported=_bit(cap, 13),
        )
    ctl = _cap_u16(cfg, offset, 0x06, cap_end)
    if ctl is not None:
        fields["multicast_control"] = _reg(
            ctl, 2,
            multicast_group_position=_bits(ctl, 5, 0),
            num_multicast_groups=_bits(ctl, 11, 6),
            mc_ecrc_regeneration_enable=_bit(ctl, 12),
            mc_ecrc_check_enable=_bit(ctl, 13),
            multicast_enable=_bit(ctl, 15),
        )

    def u64(rel):
        lo = _cap_u32(cfg, offset, rel, cap_end)
        hi = _cap_u32(cfg, offset, rel + 4, cap_end)
        if lo is None or hi is None:
            return None
        return (hi << 32) | lo

    base = u64(0x08)
    if base is not None:
        fields["multicast_base_address"] = base
        fields["multicast_base_address_hex"] = f"0x{base:016X}"
    receive = u64(0x10)
    if receive is not None:
        fields["multicast_receive"] = _reg(
            receive, 8,
            receive_groups=[g for g in range(64) if receive & (1 << g)],
        )
    block_all = u64(0x18)
    if block_all is not None:
        fields["multicast_block_all"] = _reg(
            block_all, 8,
            blocked_groups=[g for g in range(64) if block_all & (1 << g)],
        )
    overlay_base = u64(0x20)
    if overlay_base is not None:
        fields["multicast_overlay_base_address"] = overlay_base
        fields["multicast_overlay_base_address_hex"] = f"0x{overlay_base:016X}"
    overlay_size = _cap_u32(cfg, offset, 0x28, cap_end)
    if overlay_size is not None:
        fields["multicast_overlay_size"] = _reg(overlay_size, 4)
    return fields


def decode_pri(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Page Request Interface (0x0013)."""
    fields = {}
    ctl = _cap_u16(cfg, offset, 0x04, cap_end)
    if ctl is not None:
        fields["pri_control"] = _reg(
            ctl, 2, enable=_bit(ctl, 0), reset=_bit(ctl, 1)
        )
    status = _cap_u16(cfg, offset, 0x06, cap_end)
    if status is not None:
        fields["pri_status"] = _reg(
            status, 2,
            response_failure=_bit(status, 0),
            unexpected_page_request_group_index=_bit(status, 1),
            prg_response_failure=_bit(status, 8),
            stopped=_bit(status, 9),
        )
    capacity = _cap_u32(cfg, offset, 0x08, cap_end)
    if capacity is not None:
        fields["outstanding_page_request_capacity"] = capacity
    allocation = _cap_u32(cfg, offset, 0x0C, cap_end)
    if allocation is not None:
        fields["outstanding_page_request_allocation"] = allocation
    return fields


def decode_pasid(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Process Address Space ID (0x001B)."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        width = _bits(cap, 12, 8)
        fields["pasid_capability"] = _reg(
            cap, 2,
            exec_permission_supported=_bit(cap, 1),
            privileged_mode_supported=_bit(cap, 2),
            max_pasid_width=width,
            max_pasids=1 << width,
        )
    ctl = _cap_u16(cfg, offset, 0x06, cap_end)
    if ctl is not None:
        fields["pasid_control"] = _reg(
            ctl, 2,
            pasid_enable=_bit(ctl, 0),
            exec_permission_enable=_bit(ctl, 1),
            privileged_mode_enable=_bit(ctl, 2),
        )
    return fields


def decode_dpa(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Dynamic Power Allocation (0x0016)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    substate_max = 0
    if cap is not None:
        substate_max = _bits(cap, 4, 0)
        fields["dpa_capability"] = _reg(
            cap, 4,
            substate_max=substate_max,
            transition_latency_value=_bits(cap, 12, 5),
            transition_latency_scale=_bits(cap, 14, 13),
            power_allocation_scale=_bits(cap, 17, 15),
        )
    latency = _cap_u32(cfg, offset, 0x08, cap_end)
    if latency is not None:
        fields["dpa_latency_indicator"] = _reg(latency, 4)
    status = _cap_u8(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["dpa_status"] = _reg(
            status, 1,
            substate_status=_bits(status, 4, 0),
            substate_control_enable_status=_bit(status, 5),
        )
    ctl = _cap_u8(cfg, offset, 0x0D, cap_end)
    if ctl is not None:
        fields["dpa_control"] = _reg(
            ctl, 1,
            substate_control=_bits(ctl, 4, 0),
            substate_control_enable=_bit(ctl, 5),
        )
    allocations = []
    for i in range(min(substate_max + 1, 32)):
        val = _cap_u8(cfg, offset, 0x10 + i, cap_end)
        if val is None:
            break
        allocations.append({"substate": i, "power_allocation": val})
    if allocations:
        fields["power_allocation_array"] = allocations
    return fields


TPH_ST_MODES = {0: "No ST Mode", 1: "Interrupt Vector Mode", 2: "Device Specific Mode"}


def decode_tph(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """TPH Requester (0x0017)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    table_size = 0
    table_location = 0
    if cap is not None:
        table_size = _bits(cap, 26, 16)
        table_location = _bits(cap, 10, 9)
        fields["tph_requester_capability"] = _reg(
            cap, 4,
            no_st_mode_supported=_bit(cap, 0),
            interrupt_vector_mode_supported=_bit(cap, 1),
            device_specific_mode_supported=_bit(cap, 2),
            extended_tph_requester_supported=_bit(cap, 8),
            st_table_location=table_location,
            st_table_location_name={0: "Not Present", 1: "In TPH Capability", 2: "In MSI-X Table"}.get(
                table_location, f"Unknown ({table_location})"
            ),
            st_table_size=table_size,
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        mode = _bits(ctl, 2, 0)
        fields["tph_requester_control"] = _reg(
            ctl, 4,
            st_mode_select=mode,
            st_mode_select_name=TPH_ST_MODES.get(mode, f"Unknown ({mode})"),
            tph_requester_enable=_bits(ctl, 9, 8),
        )
    if table_location == 1 and table_size:
        entries = []
        for i in range(min(table_size, 64)):
            val = _cap_u16(cfg, offset, 0x0C + i * 2, cap_end)
            if val is None:
                break
            entries.append({"index": i, "steering_tag": val})
        if entries:
            fields["st_table"] = entries
    return fields


def _ltr_latency_ns(value: int, scale: int) -> int:
    """LTR latency encoding: Value * 2^(5*Scale) nanoseconds."""
    return value << (5 * scale)


def decode_ltr(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Latency Tolerance Reporting (0x0018)."""
    fields = {}
    for rel, key in ((0x04, "max_snoop_latency"), (0x06, "max_no_snoop_latency")):
        val = _cap_u16(cfg, offset, rel, cap_end)
        if val is not None:
            value = _bits(val, 9, 0)
            scale = _bits(val, 12, 10)
            fields[key] = _reg(
                val, 2,
                latency_value=value,
                latency_scale=scale,
                latency_ns=_ltr_latency_ns(value, scale),
            )
    return fields


def decode_pmux(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Protocol Multiplexing (0x001A): Capability/Control dwords."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["pmux_capability"] = _reg(
            cap, 4, pmux_supported=_bit(cap, 0)
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["pmux_control"] = _reg(ctl, 4, pmux_enable=_bit(ctl, 0))
    return fields


def decode_lnr(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """LN Requester (0x001C)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["ln_requester_capability"] = _reg(
            cap, 4, ln_cls=_bits(cap, 1, 0)
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["ln_requester_control"] = _reg(
            ctl, 4, ln_requester_enable=_bit(ctl, 0)
        )
    return fields


def decode_ptm(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Precision Time Measurement (0x001F)."""
    fields = {}
    cap = _cap_u8(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["ptm_capability"] = _reg(
            cap, 1,
            requester_capable=_bit(cap, 0),
            responder_capable=_bit(cap, 1),
            root_capable=_bit(cap, 2),
        )
    granularity = _cap_u8(cfg, offset, 0x05, cap_end)
    if granularity is not None:
        fields["local_clock_granularity_ns"] = granularity
    ctl = _cap_u8(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["ptm_control"] = _reg(
            ctl, 1,
            ptm_enable=_bit(ctl, 0),
            root_select=_bit(ctl, 1),
        )
    eff = _cap_u8(cfg, offset, 0x09, cap_end)
    if eff is not None:
        fields["effective_granularity_ns"] = eff
    return fields


def decode_frs(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """FRS Queueing (0x0021): Capability/Control/Status dwords."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["frs_capability"] = _reg(
            cap, 4,
            frs_queue_max_depth=_bits(cap, 7, 0),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["frs_control"] = _reg(ctl, 4, frs_enable=_bit(ctl, 0))
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["frs_status"] = _reg(
            status, 4,
            frs_queue_depth=_bits(status, 7, 0),
            frs_overflow=_bit(status, 8),
        )
    return fields


def decode_rtr(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Readiness Time Reporting (0x0022). Time fields are reported as
    raw Value/Scale pairs (time = Value * 2^Scale, unit per spec)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["readiness_time_reporting_capability"] = _reg(
            cap, 4,
            reset_time_value=_bits(cap, 7, 0),
            reset_time_scale=_bits(cap, 10, 8),
            flr_time_value=_bits(cap, 23, 16),
            flr_time_scale=_bits(cap, 26, 24),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["readiness_time_reporting_control"] = _reg(
            ctl, 4,
            reset_time_reporting_enable=_bit(ctl, 0),
            flr_time_reporting_enable=_bit(ctl, 1),
        )
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["readiness_time_reporting_status"] = _reg(
            status, 4,
            reset_time_valid=_bit(status, 0),
            flr_time_valid=_bit(status, 1),
        )
    return fields


def _decode_rebar_like(cfg: bytes, offset: int, cap_end: int, vf: bool) -> dict:
    """Shared Resizable BAR / VF Resizable BAR decode."""
    fields = {}
    first_cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if first_cap is None:
        return fields
    count = _bits(first_cap, 4, 3) + 1
    fields["number_of_vf_resizable_bars" if vf else "number_of_resizable_bars"] = count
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
                "vf_bar_index" if vf else "bar_index": _bits(cap, 2, 0),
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


def decode_vf_resizable_bar(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """VF Resizable BAR (0x0024)."""
    return _decode_rebar_like(cfg, offset, cap_end, vf=True)


def decode_dl_feature(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Data Link Feature (0x0025)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["data_link_feature_capabilities"] = _reg(
            cap, 4,
            local_scaled_flow_control_supported=_bit(cap, 0),
            local_data_link_feature_exchange_supported=_bit(cap, 31),
        )
    status = _cap_u32(cfg, offset, 0x08, cap_end)
    if status is not None:
        fields["data_link_feature_status"] = _reg(
            status, 4,
            remote_scaled_flow_control_supported=_bit(status, 0),
            remote_data_link_feature_supported=_bit(status, 31),
        )
    return fields


def decode_pl16(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Physical Layer 16.0 GT/s (0x0026)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["pl16_capability"] = _reg(
            cap, 4,
            equalization_bypass_to_highest_rate_support=_bit(cap, 0),
            no_equalization_needed_support=_bit(cap, 1),
            independent_equalization_presets_supported=_bit(cap, 2),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["pl16_control"] = _reg(ctl, 4)
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["pl16_status"] = _reg(
            status, 4,
            equalization_16gts_complete=_bit(status, 0),
            equalization_16gts_phase_1_successful=_bit(status, 1),
            equalization_16gts_phase_2_successful=_bit(status, 2),
            equalization_16gts_phase_3_successful=_bit(status, 3),
            link_equalization_request_16gts=_bit(status, 4),
        )
    for rel, key in (
        (0x10, "local_data_parity_mismatch_status"),
        (0x14, "first_retimer_data_parity_mismatch_status"),
        (0x18, "second_retimer_data_parity_mismatch_status"),
    ):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is not None:
            fields[key] = _reg(
                val, 4, lanes_with_mismatch=[i for i in range(32) if val & (1 << i)]
            )
    return fields


def decode_lane_margining(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Lane Margining at the Receiver (0x0027): capabilities/status
    plus one Control/Status pair per lane."""
    fields = {}
    cap = _cap_u16(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["lane_margining_capabilities"] = _reg(
            cap, 2,
            margining_uses_driver=_bit(cap, 0),
            margining_error_counter_supported=_bit(cap, 1),
            margining_sample_count_supported=_bit(cap, 2),
            margining_ind_error_sampler_supported=_bit(cap, 3),
            margining_sample_reporting_method=_bit(cap, 4),
            margining_max_voltage_offset=_bits(cap, 9, 5),
            margining_max_timing_offset=_bits(cap, 14, 10),
        )
    status = _cap_u16(cfg, offset, 0x06, cap_end)
    if status is not None:
        fields["lane_margining_status"] = _reg(
            status, 2,
            margining_ready=_bit(status, 0),
            margining_software_ready=_bit(status, 1),
        )
    lane_count = ctx.get("link_width") or 32
    lanes = []
    for lane in range(min(lane_count, 32)):
        rel = 0x08 + lane * 4
        ctl = _cap_u16(cfg, offset, rel, cap_end)
        if ctl is None:
            break
        entry = {
            "lane": lane,
            "control": _reg(
                ctl, 2,
                receiver_number=_bits(ctl, 2, 0),
                margin_type=_bits(ctl, 5, 3),
                usage_model=_bit(ctl, 6),
                margin_payload=_bits(ctl, 15, 8),
            ),
        }
        lstatus = _cap_u16(cfg, offset, rel + 2, cap_end)
        if lstatus is not None:
            entry["status"] = _reg(
                lstatus, 2,
                receiver_number=_bits(lstatus, 2, 0),
                margin_type=_bits(lstatus, 5, 3),
                usage_model=_bit(lstatus, 6),
                margin_payload=_bits(lstatus, 15, 8),
            )
        lanes.append(entry)
    if lanes:
        fields["lanes"] = lanes
    return fields


def decode_hierarchy_id(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Hierarchy ID (0x0028)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        hid = _bits(cap, 15, 0)
        fields["hierarchy_id_capability"] = _reg(
            cap, 4,
            hierarchy_id=hid,
            hierarchy_id_hex=f"0x{hid:04X}",
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["hierarchy_id_control"] = _reg(ctl, 4)
    return fields


NPEM_BITS = [
    (0, "npem"),
    (1, "reset"),
    (2, "ok"),
    (3, "locate"),
    (4, "fail"),
    (5, "rebuild"),
    (6, "pfa"),
    (7, "hot_spare"),
    (8, "in_a_critical_array"),
    (9, "in_a_failed_array"),
    (10, "rebuild_abort"),
]


def decode_npem(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Native PCIe Enclosure Management (0x0029)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["npem_capability"] = _reg(
            cap, 4,
            **{f"{name}_capable": _bit(cap, bit) for bit, name in NPEM_BITS},
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["npem_control"] = _reg(
            ctl, 4,
            npem_enable=_bit(ctl, 0),
            **{f"{name}_enable": _bit(ctl, bit) for bit, name in NPEM_BITS[1:]},
        )
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["npem_status"] = _reg(
            status, 4,
            **{f"{name}_status": _bit(status, bit) for bit, name in NPEM_BITS[1:]},
        )
    return fields


def decode_pl32(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Physical Layer 32.0 GT/s (0x002A)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["pl32_capability"] = _reg(
            cap, 4,
            equalization_bypass_to_highest_rate_support=_bit(cap, 0),
            no_equalization_needed_support=_bit(cap, 1),
            alternate_protocols_supported=_bit(cap, 2),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["pl32_control"] = _reg(ctl, 4)
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["pl32_status"] = _reg(
            status, 4,
            equalization_32gts_complete=_bit(status, 0),
            equalization_32gts_phase_1_successful=_bit(status, 1),
            equalization_32gts_phase_2_successful=_bit(status, 2),
            equalization_32gts_phase_3_successful=_bit(status, 3),
            link_equalization_request_32gts=_bit(status, 4),
        )
    selection = _cap_u32(cfg, offset, 0x10, cap_end)
    if selection is not None:
        fields["alternate_protocol_selection"] = _reg(selection, 4)
    return fields


def decode_alternate_protocol(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Alternate Protocol (0x002B): capability/control + AP entries."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    count = 0
    if cap is not None:
        count = _bits(cap, 3, 0)
        fields["alternate_protocol_capability"] = _reg(
            cap, 4, alternate_protocol_count=count
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["alternate_protocol_control"] = _reg(ctl, 4)
    entries = []
    rel = 0x0C
    for i in range(min(count, 16)):
        header = _cap_u32(cfg, offset, rel, cap_end)
        if header is None:
            break
        entries.append(
            {
                "index": i,
                "protocol_id": _bits(header, 7, 0),
                "value": header,
                "value_hex": f"0x{header:08X}",
            }
        )
        rel += 8
    if entries:
        fields["entries"] = entries
    return fields


def decode_sfi(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """System Firmware Intermediary (0x002C): Capability/Control/Status."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["sfi_capability"] = _reg(
            cap, 4,
            sfi_capable=_bit(cap, 0),
            number_of_sfi_capabilities=_bits(cap, 15, 8),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["sfi_control"] = _reg(ctl, 4, sfi_enable=_bit(ctl, 0))
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["sfi_status"] = _reg(status, 4, sfi_active=_bit(status, 0))
    dwords = _raw_dwords(cfg, offset, cap_end, start_rel=0x10)
    if dwords:
        fields["raw_dwords"] = dwords
    return fields


def decode_doe(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Data Object Exchange (0x002E)."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["doe_capability"] = _reg(
            cap, 4,
            interrupt_supported=_bit(cap, 0),
            interrupt_message_number=_bits(cap, 10, 1),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["doe_control"] = _reg(
            ctl, 4,
            abort=_bit(ctl, 0),
            interrupt_enable=_bit(ctl, 1),
            go=_bit(ctl, 31),
        )
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["doe_status"] = _reg(
            status, 4,
            busy=_bit(status, 0),
            interrupt_status=_bit(status, 1),
            error=_bit(status, 2),
            data_object_ready=_bit(status, 31),
        )
    for rel, key in ((0x10, "doe_write_data_mailbox"), (0x14, "doe_read_data_mailbox")):
        val = _cap_u32(cfg, offset, rel, cap_end)
        if val is not None:
            fields[key] = _reg(val, 4)
    return fields


def decode_ide(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Integrity and Data Encryption (0x0030): Capability/Control/Status
    plus raw per-stream registers."""
    fields = {}
    cap = _cap_u32(cfg, offset, 0x04, cap_end)
    if cap is not None:
        fields["ide_capability"] = _reg(
            cap, 4,
            link_ide_supported=_bit(cap, 0),
            selective_ide_supported=_bit(cap, 1),
            flow_through_ide_supported=_bit(cap, 2),
            partial_header_encryption_supported=_bit(cap, 3),
            aggregation_supported=_bit(cap, 4),
            pc_mode_supported=_bit(cap, 5),
            k_mode_supported=_bit(cap, 6),
            key_management_supported=_bit(cap, 7),
        )
    ctl = _cap_u32(cfg, offset, 0x08, cap_end)
    if ctl is not None:
        fields["ide_control"] = _reg(
            ctl, 4,
            link_ide_enable=_bit(ctl, 0),
            selective_ide_enable=_bit(ctl, 1),
            flow_through_ide_enable=_bit(ctl, 2),
        )
    status = _cap_u32(cfg, offset, 0x0C, cap_end)
    if status is not None:
        fields["ide_status"] = _reg(status, 4)
    dwords = _raw_dwords(cfg, offset, cap_end, start_rel=0x10)
    if dwords:
        fields["stream_registers_raw"] = dwords
    return fields


def decode_generic_extended(cfg: bytes, offset: int, cap_end: int, ctx: dict) -> dict:
    """Fallback for Extended Capabilities without a field-level
    decoder: expose the raw body dwords."""
    dwords = _raw_dwords(cfg, offset, cap_end)
    return {"raw_dwords": dwords} if dwords else {}


EXT_CAP_DECODERS = {
    0x0001: decode_aer,
    0x0002: decode_vc,
    0x0003: decode_dsn,
    0x0004: decode_power_budget,
    0x0005: decode_rcld,
    0x0006: decode_rcilc,
    0x0007: decode_rcecea,
    0x0008: decode_mfvc,
    0x0009: decode_vc,
    0x000A: decode_rcrb,
    0x000B: decode_vsec,
    0x000D: decode_acs,
    0x000E: decode_ari,
    0x000F: decode_ats,
    0x0010: decode_sriov,
    0x0011: decode_mriov,
    0x0012: decode_multicast,
    0x0013: decode_pri,
    0x0015: decode_resizable_bar,
    0x0016: decode_dpa,
    0x0017: decode_tph,
    0x0018: decode_ltr,
    0x0019: decode_secondary_pcie,
    0x001A: decode_pmux,
    0x001B: decode_pasid,
    0x001C: decode_lnr,
    0x001D: decode_dpc,
    0x001E: decode_l1ss,
    0x001F: decode_ptm,
    0x0021: decode_frs,
    0x0022: decode_rtr,
    0x0023: decode_vsec,
    0x0024: decode_vf_resizable_bar,
    0x0025: decode_dl_feature,
    0x0026: decode_pl16,
    0x0027: decode_lane_margining,
    0x0028: decode_hierarchy_id,
    0x0029: decode_npem,
    0x002A: decode_pl32,
    0x002B: decode_alternate_protocol,
    0x002C: decode_sfi,
    0x002E: decode_doe,
    0x0030: decode_ide,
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
    ctx = {"header_type": (cfg[PCI_HEADER_TYPE_OFF] & 0x7F) if len(cfg) > PCI_HEADER_TYPE_OFF else 0}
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
        else:
            decoder = STANDARD_CAP_DECODERS.get(capid, decode_generic_standard)
            entry["fields"] = decoder(cfg, ofs, cap_end, ctx)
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
        decoder = EXT_CAP_DECODERS.get(capid, decode_generic_extended)
        entry["fields"] = decoder(cfg, ofs, cap_end, ctx)
        decoded.append(entry)
    return decoded


LINK_SPEED_GTPS = {1: 2.5, 2: 5.0, 3: 8.0, 4: 16.0, 5: 32.0, 6: 64.0}
# Approximate payload efficiency after line coding (8b/10b for
# Gen1/Gen2, 128b/130b for Gen3-Gen5; Gen6 FLIT/PAM4 approximated).
LINK_ENCODING_EFFICIENCY = {1: 0.8, 2: 0.8, 3: 128 / 130, 4: 128 / 130, 5: 128 / 130, 6: 0.96}


def _link_bandwidth_gbps(speed_enc: int, width: int) -> Optional[float]:
    gtps = LINK_SPEED_GTPS.get(speed_enc)
    if gtps is None or not width:
        return None
    eff = LINK_ENCODING_EFFICIENCY.get(speed_enc, 1.0)
    return round(gtps * width * eff / 8.0, 3)


def summarize_link(pcie_fields: dict) -> dict:
    """Summarize link state vs capability: downgrade warnings and an
    approximate bandwidth estimate. Empty dict when the device has
    no PCIe Capability link registers."""
    link_cap = pcie_fields.get("link_capabilities") or {}
    link_status = pcie_fields.get("link_status") or {}
    if not link_cap and not link_status:
        return {}
    max_speed = link_cap.get("max_link_speed", 0)
    max_width = link_cap.get("maximum_link_width", 0)
    cur_speed = link_status.get("current_link_speed", 0)
    cur_width = link_status.get("negotiated_link_width", 0)
    if not max_speed and not cur_speed and not max_width and not cur_width:
        # All-zero link registers (e.g. host bridges without a real
        # link): no link state to summarize, and warning about a
        # "down" link would be noise.
        return {}
    dll_active = bool(link_status.get("data_link_layer_link_active"))
    warnings = []
    speed_downgraded = bool(cur_speed and max_speed and cur_speed < max_speed)
    width_downgraded = bool(cur_width and max_width and cur_width < max_width)
    if speed_downgraded:
        warnings.append(
            f"Link speed downgraded: {link_speed_name(cur_speed)} "
            f"(capable of {link_speed_name(max_speed)})"
        )
    if width_downgraded:
        warnings.append(
            f"Link width downgraded: x{cur_width} (capable of x{max_width})"
        )
    if link_status and not dll_active:
        warnings.append("Data Link Layer link is not active (link down or training)")
    if link_status.get("link_training"):
        warnings.append("Link is currently training")
    summary = {
        "max_link_speed": max_speed,
        "max_link_speed_name": link_speed_name(max_speed) if max_speed else None,
        "maximum_link_width": max_width,
        "current_link_speed": cur_speed,
        "current_link_speed_name": link_speed_name(cur_speed) if cur_speed else None,
        "negotiated_link_width": cur_width,
        "link_up": dll_active,
        "link_training": bool(link_status.get("link_training")),
        "speed_downgraded": speed_downgraded,
        "width_downgraded": width_downgraded,
        "current_bandwidth_gbps_approx": _link_bandwidth_gbps(cur_speed, cur_width),
        "max_bandwidth_gbps_approx": _link_bandwidth_gbps(max_speed, max_width),
        "warnings": warnings,
    }
    link_status2 = pcie_fields.get("link_status_2") or {}
    if link_status2:
        summary["equalization"] = {
            "8gts_complete": bool(link_status2.get("equalization_8gts_complete")),
            "8gts_requested": bool(link_status2.get("link_equalization_request_8gts")),
            "16gts_complete": bool(link_status2.get("equalization_16gts_complete")),
            "16gts_requested": bool(link_status2.get("link_equalization_request_16gts")),
        }
    link_ctl2 = pcie_fields.get("link_control_2") or {}
    if link_ctl2:
        summary["target_link_speed"] = link_ctl2.get("target_link_speed")
        summary["target_link_speed_name"] = link_ctl2.get("target_link_speed_name")
    return summary


def _find_cap_fields(caps: list, cap_id: int) -> dict:
    for cap in caps:
        if cap["id"] == cap_id:
            return cap["fields"]
    return {}


def enrich_bars_with_rebar(header: dict, ext_caps: list) -> None:
    """Fill BAR size/range from Resizable BAR current sizes (in place).

    Config space alone cannot report a BAR's size without a sizing
    probe (writing all-ones), which this tool never does implicitly;
    Resizable BAR and the sysfs ``resource`` file are the safe
    sources. Sysfs sizes are applied separately by
    enrich_bars_with_resources().
    """
    rebar = _find_cap_fields(ext_caps, 0x0015)
    by_index = {}
    for entry in rebar.get("bars", []):
        by_index[entry["bar_index"]] = entry
    for bar in header.get("bars", []):
        entry = by_index.get(bar["index"])
        if entry is None:
            continue
        size = entry["current_size_bytes"]
        bar["resizable"] = True
        bar["size_bytes"] = size
        bar["size"] = entry["current_size"]
        bar["supported_sizes"] = entry["supported_sizes"]
        bar["supported_sizes_bytes"] = entry["supported_sizes_bytes"]
        if bar["implemented"] and bar["address"]:
            bar["address_end"] = bar["address"] + size - 1
            bar["address_range"] = f"0x{bar['address']:X}-0x{bar['address_end']:X}"


def build_summary(decoded_caps: list, ext_caps: list, header: dict) -> dict:
    """Top-level health summary: link downgrade warnings, AER error
    state, device-status error bits, and BAR inventory."""
    pcie_fields = _find_cap_fields(decoded_caps, PCIE_CAP_ID)
    summary = {}
    link = summarize_link(pcie_fields)
    if link:
        summary["link"] = link
    aer = _find_cap_fields(ext_caps, 0x0001)
    if aer.get("summary") is not None:
        summary["aer"] = aer["summary"]
    dev_status = pcie_fields.get("device_status") or {}
    if dev_status:
        summary["device_status_errors"] = {
            "correctable_error_detected": bool(dev_status.get("correctable_error_detected")),
            "non_fatal_error_detected": bool(dev_status.get("non_fatal_error_detected")),
            "fatal_error_detected": bool(dev_status.get("fatal_error_detected")),
            "unsupported_request_detected": bool(
                dev_status.get("unsupported_request_detected")
            ),
            "transactions_pending": bool(dev_status.get("transactions_pending")),
        }
    bars = []
    for bar in header.get("bars", []):
        if not bar.get("implemented"):
            continue
        item = {
            "index": bar["index"],
            "kind": bar["kind"],
            "address": bar["address"],
            "address_hex": bar["address_hex"],
            "size_bytes": bar.get("size_bytes"),
        }
        if bar.get("address_range"):
            item["address_range"] = bar["address_range"]
        bars.append(item)
    summary["bars"] = bars
    parity_mismatches = {}
    for cap_id, label in ((0x0026, "pl16"), (0x002A, "pl32")):
        cap_fields = _find_cap_fields(ext_caps, cap_id)
        for key, val in cap_fields.items():
            if "parity_mismatch" in key and isinstance(val, dict):
                lanes = val.get("lanes_with_mismatch") or []
                if lanes:
                    parity_mismatches[f"{label}.{key}"] = lanes
    if parity_mismatches:
        summary["parity_mismatches"] = parity_mismatches
    warnings = list(link.get("warnings", [])) if link else []
    if parity_mismatches:
        warnings.append(f"Data parity mismatches reported: {parity_mismatches}")
    if aer.get("summary", {}).get("active_errors_present"):
        warnings.append(
            f"AER active errors present (severity: {aer['summary']['severity']})"
        )
    if dev_status.get("fatal_error_detected"):
        warnings.append("Device Status reports a fatal error")
    summary["warnings"] = warnings
    summary["healthy"] = not warnings
    return summary


def decode_config(
    cfg: bytes, bdf: Optional[str] = None, pci_ids: Optional[dict] = None
) -> dict:
    """Decode a whole config-space snapshot into one structured dict.

    Schema: {"device": {...}, "header": {...}, "capabilities": [...],
    "extended_capabilities": [...], "summary": {...},
    "config_size": int, "warnings": [...]}. Each capability entry
    carries offset/id/name plus a "fields" dict of decoded
    registers; each register is {"value": int, "value_hex": str,
    <subfields...>}. ``pci_ids`` optionally supplies a parsed
    pci.ids table for vendor/device names.
    """
    if pci_ids is None:
        pci_ids = _default_pci_ids()
    header = decode_header(cfg)
    caps = decode_capabilities(cfg)
    ext_caps = decode_extended_capabilities(cfg)
    enrich_bars_with_rebar(header, ext_caps)
    device = {}
    if bdf is not None:
        device["bdf"] = normalize_bdf(bdf)
    device_name = lookup_device_name(header["vendor_id"], header["device_id"], pci_ids)
    device.update(
        {
            "vendor_id": header["vendor_id"],
            "vendor_id_hex": f"0x{header['vendor_id']:04X}",
            "vendor_name": lookup_vendor_name(header["vendor_id"], pci_ids),
            "device_id": header["device_id"],
            "device_id_hex": f"0x{header['device_id']:04X}",
            "device_name": device_name,
            "header_type": header["header_type"],
            "class_code": header["class_code_combined"],
            "class_name": header["class_name"],
        }
    )
    warnings = []
    if len(cfg) < PCI_CONFIG_SIZE_EXT:
        warnings.append(
            f"Config snapshot is {len(cfg)} bytes; Extended Capabilities "
            "beyond the snapshot are not decoded."
        )
    if header["vendor_id"] == 0xFFFF:
        warnings.append(
            "Vendor ID reads 0xFFFF: the function is not responding "
            "(removed, powered down, or link down)."
        )
    return {
        "device": device,
        "header": header,
        "capabilities": caps,
        "extended_capabilities": ext_caps,
        "summary": build_summary(caps, ext_caps, header),
        "config_size": len(cfg),
        "warnings": warnings,
    }


# ---------------- sysfs system context ----------------
IORESOURCE_IO = 0x00000100
IORESOURCE_MEM = 0x00000200
IORESOURCE_PREFETCH = 0x00002000
IORESOURCE_READONLY = 0x00004000
IORESOURCE_SIZEALIGN = 0x00008000
IORESOURCE_MEM_64 = 0x00100000


def _parse_sysfs_int(text: Optional[str]) -> Optional[int]:
    if text is None:
        return None
    try:
        return int(text.strip(), 0)
    except ValueError:
        return None


def _parse_link_speed_text(text: Optional[str]) -> Optional[float]:
    """Parse sysfs link speed text like '16.0 GT/s PCIe' -> 16.0."""
    if not text:
        return None
    match = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)", text)
    return float(match.group(1)) if match else None


def parse_resource_text(text: str) -> list:
    """Parse a sysfs ``resource`` file: start/end/flags per line.

    Lines 0-5 are BAR0-5, line 6 is the ROM BAR, lines 7+ are bridge
    windows. Size is end-start+1 when start is non-zero; this is the
    kernel's own accounting, obtained without any sizing probe.
    """
    resources = []
    for i, line in enumerate(text.strip().splitlines()):
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            start, end, flags = (int(p, 16) for p in parts[:3])
        except ValueError:
            continue
        entry = {
            "index": i,
            "start": start,
            "start_hex": f"0x{start:X}",
            "end": end,
            "end_hex": f"0x{end:X}",
            "flags": flags,
            "flags_hex": f"0x{flags:X}",
            "size_bytes": (end - start + 1) if start else 0,
            "io": bool(flags & IORESOURCE_IO),
            "mem": bool(flags & IORESOURCE_MEM),
            "prefetchable": bool(flags & IORESOURCE_PREFETCH),
            "readonly": bool(flags & IORESOURCE_READONLY),
            "mem_64": bool(flags & IORESOURCE_MEM_64),
        }
        if entry["size_bytes"]:
            entry["size"] = _format_size(entry["size_bytes"])
        resources.append(entry)
    return resources


def get_device_context(bdf: str, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> dict:
    """Collect sysfs system context for one device (driver binding,
    IOMMU group, NUMA node, link attributes, BAR resources).

    Missing attributes degrade to None; a missing device directory
    yields {"exists": False, ...} instead of raising, so dump paths
    can include context best-effort.
    """
    bdf = normalize_bdf(bdf)
    dev_path = device_sysfs_path(bdf, sysfs_root)
    context = {"bdf": bdf, "sysfs_path": dev_path, "exists": os.path.isdir(dev_path)}
    if not context["exists"]:
        return context

    def attr(name):
        return read_sysfs_text(os.path.join(dev_path, name))

    driver_link = os.path.join(dev_path, "driver")
    if os.path.islink(driver_link):
        context["driver"] = os.path.basename(os.readlink(driver_link))
        context["driver_bound"] = True
    else:
        context["driver"] = None
        context["driver_bound"] = False
    iommu_link = os.path.join(dev_path, "iommu_group")
    context["iommu_group"] = (
        os.path.basename(os.readlink(iommu_link)) if os.path.islink(iommu_link) else None
    )
    numa = _parse_sysfs_int(attr("numa_node"))
    context["numa_node"] = numa if (numa is not None and numa >= 0) else None
    context["vendor_id"] = _parse_sysfs_int(attr("vendor"))
    context["device_id"] = _parse_sysfs_int(attr("device"))
    context["subsystem_vendor_id"] = _parse_sysfs_int(attr("subsystem_vendor"))
    context["subsystem_device_id"] = _parse_sysfs_int(attr("subsystem_device"))
    class_val = _parse_sysfs_int(attr("class"))
    if class_val is not None:
        # sysfs class is the 24-bit class code: base<<16 | sub<<8 | prog-if.
        context["class_code"] = f"0x{class_val & 0xFFFFFF:06X}"
        context["class_name"] = class_name(
            (class_val >> 16) & 0xFF, (class_val >> 8) & 0xFF, class_val & 0xFF
        )
    context["revision"] = _parse_sysfs_int(attr("revision"))
    context["enable"] = _parse_sysfs_int(attr("enable"))
    context["power_state"] = attr("power_state")
    context["current_link_speed"] = attr("current_link_speed")
    context["current_link_speed_gtps"] = _parse_link_speed_text(context["current_link_speed"])
    context["current_link_width"] = _parse_sysfs_int(attr("current_link_width"))
    context["max_link_speed"] = attr("max_link_speed")
    context["max_link_speed_gtps"] = _parse_link_speed_text(context["max_link_speed"])
    context["max_link_width"] = _parse_sysfs_int(attr("max_link_width"))
    context["secondary_bus_number"] = _parse_sysfs_int(attr("secondary_bus_number"))
    context["subordinate_bus_number"] = _parse_sysfs_int(attr("subordinate_bus_number"))
    resource_text = attr("resource")
    context["resources"] = parse_resource_text(resource_text) if resource_text else []
    context["remove_supported"] = os.path.exists(os.path.join(dev_path, "remove"))
    context["rescan_supported"] = os.path.exists(os.path.join(dev_path, "rescan"))
    return context


def enrich_bars_with_resources(header: dict, context: dict) -> None:
    """Fill BAR sizes/ranges from sysfs resource data (in place).

    Resource line i corresponds to BAR i (line 6 is the ROM). For a
    merged 64-bit BAR the resource entry at the low index carries
    the full size. Resizable BAR sizes already filled are kept when
    they agree; sysfs wins on disagreement because it reflects the
    kernel's current assignment.
    """
    resources = {r["index"]: r for r in context.get("resources", [])}
    for bar in header.get("bars", []):
        res = resources.get(bar["index"])
        if res is None or not res["size_bytes"]:
            continue
        bar["size_bytes"] = res["size_bytes"]
        bar["size"] = res.get("size") or _format_size(res["size_bytes"])
        bar["size_source"] = "sysfs_resource"
        if bar["address"]:
            bar["address_end"] = bar["address"] + res["size_bytes"] - 1
            bar["address_range"] = f"0x{bar['address']:X}-0x{bar['address_end']:X}"
    rom_res = resources.get(6)
    if rom_res is not None and header.get("expansion_rom") is not None:
        header["expansion_rom"]["size_bytes"] = rom_res["size_bytes"]
        if rom_res["size_bytes"]:
            header["expansion_rom"]["size"] = _format_size(rom_res["size_bytes"])


def list_sysfs_devices(sysfs_root: str = DEFAULT_SYSFS_ROOT) -> list:
    """List BDFs present under a sysfs devices root (sorted)."""
    try:
        names = os.listdir(sysfs_root)
    except OSError:
        return []
    bdfs = []
    for name in names:
        try:
            bdfs.append(normalize_bdf(name))
        except ValueError:
            continue
    return sorted(bdfs)


def _parent_from_realpath(bdf: str, sysfs_root: str, known: set) -> Optional[str]:
    """Parent BDF from the resolved sysfs device path, e.g.
    /sys/devices/pci0000:00/0000:00:01.0/0000:03:00.0 -> 0000:00:01.0."""
    real = os.path.realpath(device_sysfs_path(bdf, sysfs_root))
    parts = real.split(os.sep)
    bdf_parts = []
    for part in parts:
        try:
            bdf_parts.append(normalize_bdf(part))
        except ValueError:
            continue
    if len(bdf_parts) >= 2 and bdf_parts[-1] == bdf and bdf_parts[-2] in known:
        return bdf_parts[-2]
    return None


def _parent_from_bus_ranges(bdf: str, contexts: dict) -> Optional[str]:
    """Parent bridge inferred from secondary/subordinate bus ranges:
    the bridge with the smallest bus range containing this bus."""
    bus = int(bdf.split(":")[1], 16)
    best = None
    best_span = None
    for other, ctx in contexts.items():
        if other == bdf:
            continue
        secondary = ctx.get("secondary_bus_number")
        subordinate = ctx.get("subordinate_bus_number")
        if secondary is None or subordinate is None:
            continue
        if secondary <= bus <= subordinate:
            span = subordinate - secondary
            if best_span is None or span < best_span:
                best = other
                best_span = span
    return best


def build_topology(
    sysfs_root: str = DEFAULT_SYSFS_ROOT, include_link: bool = True
) -> dict:
    """Build the PCI topology tree from sysfs.

    Parent links come from resolved sysfs paths when available and
    fall back to bridge secondary/subordinate bus ranges, so the
    logic is testable against a synthetic sysfs tree. Link summaries
    are attached best-effort when config space is readable.
    """
    bdfs = list_sysfs_devices(sysfs_root)
    known = set(bdfs)
    contexts = {bdf: get_device_context(bdf, sysfs_root) for bdf in bdfs}
    nodes = {}
    for bdf in bdfs:
        ctx = contexts[bdf]
        node = {
            "bdf": bdf,
            "vendor_id": ctx.get("vendor_id"),
            "device_id": ctx.get("device_id"),
            "vendor_name": (
                lookup_vendor_name(ctx["vendor_id"], _default_pci_ids())
                if ctx.get("vendor_id") is not None
                else None
            ),
            "class_name": ctx.get("class_name"),
            "is_bridge": ctx.get("secondary_bus_number") is not None,
            "driver": ctx.get("driver"),
            "children": [],
        }
        if include_link:
            try:
                cfg = read_config(bdf, PCI_CONFIG_SIZE_EXT, sysfs_root)
                decoded = decode_config(cfg, bdf)
                link = decoded["summary"].get("link")
                if link:
                    node["link"] = {
                        "current_link_speed_name": link.get("current_link_speed_name"),
                        "negotiated_link_width": link.get("negotiated_link_width"),
                        "max_link_speed_name": link.get("max_link_speed_name"),
                        "maximum_link_width": link.get("maximum_link_width"),
                        "warnings": link.get("warnings", []),
                    }
            except (OSError, ValueError, struct.error):
                node["link"] = None
        nodes[bdf] = node
    roots = []
    for bdf in bdfs:
        parent = _parent_from_realpath(bdf, sysfs_root, known)
        if parent is None:
            parent = _parent_from_bus_ranges(bdf, contexts)
        if parent is not None and parent != bdf:
            nodes[parent]["children"].append(nodes[bdf])
        else:
            roots.append(nodes[bdf])
    for node in nodes.values():
        node["children"].sort(key=lambda n: n["bdf"])
    roots.sort(key=lambda n: n["bdf"])
    return {"roots": roots, "device_count": len(bdfs)}


def _find_subtree(node: dict, bdf: str) -> Optional[dict]:
    if node["bdf"] == bdf:
        return node
    for child in node["children"]:
        found = _find_subtree(child, bdf)
        if found is not None:
            return found
    return None


def render_topology(topology: dict, root_bdf: Optional[str] = None) -> str:
    """Render a topology tree as indented text with box-drawing lines."""
    lines = []

    def describe(node):
        parts = [node["bdf"]]
        if node.get("class_name"):
            parts.append(node["class_name"])
        if node.get("vendor_name"):
            parts.append(node["vendor_name"])
        if node.get("driver"):
            parts.append(f"driver={node['driver']}")
        link = node.get("link")
        if link:
            parts.append(
                f"link {link.get('current_link_speed_name')} x{link.get('negotiated_link_width')}"
            )
            if link.get("warnings"):
                parts.append("⚠ " + "; ".join(link["warnings"]))
        return "  ".join(parts)

    def walk(node, prefix, is_last, is_root):
        if is_root:
            lines.append(describe(node))
            child_prefix = ""
        else:
            lines.append(prefix + ("└── " if is_last else "├── ") + describe(node))
            child_prefix = prefix + ("    " if is_last else "│   ")
        children = node["children"]
        for i, child in enumerate(children):
            walk(child, child_prefix, i == len(children) - 1, False)

    roots = topology["roots"]
    if root_bdf is not None:
        target = None
        for root in roots:
            target = _find_subtree(root, normalize_bdf(root_bdf))
            if target is not None:
                break
        roots = [target] if target is not None else []
    for root in roots:
        walk(root, "", True, True)
    if not lines:
        lines.append("(no PCI devices found)")
    return "\n".join(lines)


# ---------------- snapshot / diff ----------------
def make_snapshot(
    bdf: str,
    cfg: Optional[bytes] = None,
    sysfs_root: str = DEFAULT_SYSFS_ROOT,
    include_system: bool = True,
    timestamp: Optional[str] = None,
) -> dict:
    """Capture a snapshot: decoded config + summary + sysfs context."""
    bdf = normalize_bdf(bdf)
    warnings = []
    if cfg is None:
        cfg, warnings = read_config_detailed(bdf, sysfs_root)
    decoded = decode_config(cfg, bdf)
    system = None
    if include_system:
        system = get_device_context(bdf, sysfs_root)
        if system.get("exists"):
            enrich_bars_with_resources(decoded["header"], system)
            decoded["summary"] = build_summary(
                decoded["capabilities"], decoded["extended_capabilities"], decoded["header"]
            )
    if timestamp is None:
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "tool": "simplePCI",
        "timestamp": timestamp,
        "bdf": bdf,
        "decode": decoded,
        "system": system,
        "warnings": warnings + decoded.get("warnings", []),
    }


def save_snapshot(snapshot: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, ensure_ascii=False)
        f.write("\n")


def load_snapshot(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        snapshot = json.load(f)
    if not isinstance(snapshot, dict) or "decode" not in snapshot:
        raise ValueError(f"{path}: not a simplePCI snapshot (missing 'decode')")
    if snapshot.get("schema_version") not in (None, SNAPSHOT_SCHEMA_VERSION):
        raise ValueError(
            f"{path}: unsupported snapshot schema_version {snapshot.get('schema_version')}"
        )
    return snapshot


def _cap_key(cap: dict) -> str:
    return f"0x{cap['id']:X}@0x{cap['offset']:X}"


def _diff_values(path: str, old, new, changes: list) -> None:
    if isinstance(old, dict) and isinstance(new, dict):
        for key in sorted(set(old) | set(new)):
            if key not in old:
                changes.append({"path": f"{path}.{key}", "old": None, "new": new[key], "kind": "added"})
            elif key not in new:
                changes.append({"path": f"{path}.{key}", "old": old[key], "new": None, "kind": "removed"})
            else:
                _diff_values(f"{path}.{key}", old[key], new[key], changes)
    elif isinstance(old, list) and isinstance(new, list):
        if old != new:
            changes.append({"path": path, "old": old, "new": new, "kind": "changed"})
    elif old != new:
        changes.append({"path": path, "old": old, "new": new, "kind": "changed"})


def _diff_caps(path: str, old_caps: list, new_caps: list, changes: list) -> None:
    old_map = {_cap_key(c): c for c in old_caps}
    new_map = {_cap_key(c): c for c in new_caps}
    for key in sorted(set(old_map) | set(new_map)):
        if key not in old_map:
            changes.append(
                {"path": f"{path}[{key}]", "old": None, "new": new_map[key]["name"], "kind": "cap_added"}
            )
        elif key not in new_map:
            changes.append(
                {"path": f"{path}[{key}]", "old": old_map[key]["name"], "new": None, "kind": "cap_removed"}
            )
        else:
            _diff_values(
                f"{path}[{key}].fields", old_map[key]["fields"], new_map[key]["fields"], changes
            )


def diff_snapshots(old: dict, new: dict) -> dict:
    """Diff two snapshots (or two decode dicts wrapped as snapshots).

    Capability lists are matched by (id, offset) so reordering does
    not produce noise; header/summary/system are diffed recursively.
    The summary section highlights link, AER, and BAR changes.
    """
    old_decode = old.get("decode", old)
    new_decode = new.get("decode", new)
    changes = []
    _diff_values("device", old_decode.get("device", {}), new_decode.get("device", {}), changes)
    _diff_values("header", old_decode.get("header", {}), new_decode.get("header", {}), changes)
    _diff_caps(
        "capabilities",
        old_decode.get("capabilities", []),
        new_decode.get("capabilities", []),
        changes,
    )
    _diff_caps(
        "extended_capabilities",
        old_decode.get("extended_capabilities", []),
        new_decode.get("extended_capabilities", []),
        changes,
    )
    _diff_values("summary", old_decode.get("summary", {}), new_decode.get("summary", {}), changes)
    if old.get("system") is not None or new.get("system") is not None:
        _diff_values("system", old.get("system") or {}, new.get("system") or {}, changes)

    def pick(prefixes):
        return [c for c in changes if any(c["path"].startswith(p) for p in prefixes)]

    summary = {
        "change_count": len(changes),
        "link_changes": pick(["summary.link"]),
        "aer_changes": pick(["summary.aer", "extended_capabilities[0x1@"]),
        "bar_changes": pick(["header.bars", "summary.bars"]),
        "capability_changes": pick(["capabilities", "extended_capabilities"]),
        "old_warnings": old_decode.get("summary", {}).get("warnings", []),
        "new_warnings": new_decode.get("summary", {}).get("warnings", []),
    }
    return {
        "has_changes": bool(changes),
        "old_timestamp": old.get("timestamp"),
        "new_timestamp": new.get("timestamp"),
        "bdf": new.get("bdf") or new_decode.get("device", {}).get("bdf"),
        "summary": summary,
        "changes": changes,
    }


def render_diff(diff: dict) -> str:
    lines = []
    lines.append(
        f"Snapshot diff for {diff.get('bdf')} "
        f"({diff.get('old_timestamp')} -> {diff.get('new_timestamp')})"
    )
    if not diff["has_changes"]:
        lines.append("No changes.")
        return "\n".join(lines)
    lines.append(f"{diff['summary']['change_count']} change(s):")
    for change in diff["changes"]:
        lines.append(
            f"  {change['path']}: {change['old']!r} -> {change['new']!r} ({change['kind']})"
        )
    return "\n".join(lines)


# ---------------- watch ----------------
def extract_watch_state(decoded: dict) -> dict:
    """The subset of state watch mode tracks: link, AER, device status."""
    pcie_fields = _find_cap_fields(decoded.get("capabilities", []), PCIE_CAP_ID)
    aer_fields = _find_cap_fields(decoded.get("extended_capabilities", []), 0x0001)
    link_status = pcie_fields.get("link_status") or {}
    dev_status = pcie_fields.get("device_status") or {}
    state = {
        "link": {
            "current_link_speed": link_status.get("current_link_speed"),
            "current_link_speed_name": link_status.get("current_link_speed_name"),
            "negotiated_link_width": link_status.get("negotiated_link_width"),
            "link_training": link_status.get("link_training"),
            "data_link_layer_link_active": link_status.get("data_link_layer_link_active"),
        },
        "device_status": {
            "correctable_error_detected": dev_status.get("correctable_error_detected"),
            "non_fatal_error_detected": dev_status.get("non_fatal_error_detected"),
            "fatal_error_detected": dev_status.get("fatal_error_detected"),
            "unsupported_request_detected": dev_status.get("unsupported_request_detected"),
        },
    }
    if aer_fields:
        state["aer"] = {
            "uncorrectable_error_status": (aer_fields.get("uncorrectable_error_status") or {}).get("value"),
            "correctable_error_status": (aer_fields.get("correctable_error_status") or {}).get("value"),
            "root_error_status": (aer_fields.get("root_error_status") or {}).get("value"),
            "summary_severity": (aer_fields.get("summary") or {}).get("severity"),
            "active_uncorrectable_errors": (aer_fields.get("summary") or {}).get(
                "active_uncorrectable_errors"
            ),
            "active_correctable_errors": (aer_fields.get("summary") or {}).get(
                "active_correctable_errors"
            ),
        }
    return state


def watch_device(
    bdf: str,
    interval: float = 1.0,
    count: int = 0,
    sysfs_root: str = DEFAULT_SYSFS_ROOT,
    read_config_fn=None,
    sleep_fn=None,
    output_fn=None,
    json_lines: bool = False,
) -> int:
    """Poll link/AER state, emitting only changes (plus a baseline).

    ``count`` is the number of polls (0 = run until interrupted).
    Returns the number of change events emitted (baseline excluded).
    Dependencies are injectable for tests.
    """
    if interval < 0:
        raise ValueError("watch interval must be >= 0")
    if count < 0:
        raise ValueError("watch count must be >= 0")
    bdf = normalize_bdf(bdf)
    read_config_fn = read_config_fn or (lambda b: read_config(b, PCI_CONFIG_SIZE_EXT, sysfs_root))
    sleep_fn = sleep_fn or time.sleep
    output_fn = output_fn or print
    previous = None
    events = 0
    polls = 0
    while count == 0 or polls < count:
        cfg = read_config_fn(bdf)
        state = extract_watch_state(decode_config(cfg, bdf))
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if previous is None:
            if json_lines:
                output_fn(json.dumps({"event": "baseline", "timestamp": stamp, "bdf": bdf, "state": state}, ensure_ascii=False))
            else:
                output_fn(f"[{stamp}] {bdf} baseline: {json.dumps(state, ensure_ascii=False)}")
        elif state != previous:
            events += 1
            changed = {}
            for section in sorted(set(previous) | set(state)):
                if previous.get(section) != state.get(section):
                    changed[section] = {"old": previous.get(section), "new": state.get(section)}
            if json_lines:
                output_fn(
                    json.dumps(
                        {"event": "change", "timestamp": stamp, "bdf": bdf, "changed": changed, "state": state},
                        ensure_ascii=False,
                    )
                )
            else:
                parts = []
                for section, delta in changed.items():
                    parts.append(f"{section}: {delta['old']} -> {delta['new']}")
                output_fn(f"[{stamp}] {bdf} changed: " + "; ".join(parts))
        previous = state
        polls += 1
        if count == 0 or polls < count:
            sleep_fn(interval)
    return events


# ---------------- guarded sysfs operations ----------------
def rescan_bus(
    yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> bool:
    """Trigger a PCI bus rescan (/sys/bus/pci/rescan)."""
    rescan_path = os.path.join(os.path.dirname(sysfs_root.rstrip("/")), "rescan")
    if not os.path.exists(rescan_path):
        print(f"Bus rescan not available ({rescan_path} missing)")
        return False
    warn_if_not_root("PCI rescan")
    if not confirm_action(
        "Rescan the PCI bus? Newly appeared devices will be enumerated; "
        "removed devices stay removed until reboot or rescan of their bridge.",
        yes,
    ):
        return False
    try:
        write_sysfs_text(rescan_path, "1")
    except OSError as exc:
        print(f"Error: bus rescan failed: {exc}", file=sys.stderr)
        return False
    print("PCI bus rescan triggered")
    return True


def rescan_device(
    bdf: str, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> bool:
    """Trigger a rescan below one device/bridge (<dev>/rescan)."""
    bdf = normalize_bdf(bdf)
    rescan_path = os.path.join(device_sysfs_path(bdf, sysfs_root), "rescan")
    if not os.path.exists(rescan_path):
        print(f"{bdf}: device rescan not available ({rescan_path} missing)")
        return False
    warn_if_not_root("PCI rescan")
    if not confirm_action(f"Rescan PCI devices below {bdf}?", yes):
        return False
    try:
        write_sysfs_text(rescan_path, "1")
    except OSError as exc:
        print(f"Error: device rescan failed: {exc}", file=sys.stderr)
        return False
    print(f"{bdf}: rescan triggered")
    return True


_BDF_COMPONENT_RE = re.compile(r"^\d{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.\d$")


def _bdfs_in_path(path: str) -> set:
    """PCI BDFs appearing as components of a sysfs device path."""
    return {part.lower() for part in path.split(os.sep)
            if _BDF_COMPONENT_RE.match(part)}


def rootfs_pci_bdfs(
    sysfs_root: str = DEFAULT_SYSFS_ROOT,
    mounts_path: str = "/proc/mounts",
) -> set:
    """BDFs of the PCI chain backing the root filesystem.

    Resolves the "/" mount source through <sysfs>/dev/block (and
    device-mapper slaves) and collects every PCI BDF on the path
    from the root port down to the storage controller. Returns an
    empty set when the root filesystem is not on a PCI block
    device (tmpfs/container roots) or cannot be resolved; callers
    treat empty as "no known rootfs chain", never as proof of
    safety.
    """
    source = None
    try:
        with open(mounts_path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "/":
                    source = parts[0]
                    break
    except OSError:
        return set()
    if not source or not source.startswith("/dev/"):
        return set()
    # sysfs_root is <sysfs>/bus/pci/devices; dev/block sits at <sysfs>/dev/block.
    sysfs_base = os.path.normpath(os.path.join(sysfs_root, "..", "..", ".."))
    dev_block = os.path.join(sysfs_base, "dev", "block")
    match_names = {os.path.basename(source)}
    if os.path.exists(source):
        match_names.add(os.path.basename(os.path.realpath(source)))
    bdfs = set()

    def collect(real_path: str, depth: int = 0) -> None:
        bdfs.update(_bdfs_in_path(real_path))
        if depth >= 3:
            return
        slaves = os.path.join(real_path, "slaves")
        try:
            names = os.listdir(slaves)
        except OSError:
            return
        for name in names:
            collect(os.path.realpath(os.path.join(slaves, name)), depth + 1)

    try:
        entries = os.listdir(dev_block)
    except OSError:
        return set()
    for entry in entries:
        real_path = os.path.realpath(os.path.join(dev_block, entry))
        components = set(real_path.split(os.sep))
        if components & match_names:
            collect(real_path)
    return bdfs


def _refuse_if_rootfs_chain(bdf: str, action: str, sysfs_root: str,
                            mounts_path: str = "/proc/mounts") -> bool:
    """True (after printing) when bdf backs the root filesystem."""
    if bdf.lower() in rootfs_pci_bdfs(sysfs_root, mounts_path):
        print(
            f"{bdf}: refusing to {action}: this device is on the PCI "
            "chain backing the root filesystem; the system would lose "
            "its root device"
        )
        return True
    return False


def remove_device(
    bdf: str,
    yes: bool = False,
    force: bool = False,
    sysfs_root: str = DEFAULT_SYSFS_ROOT,
    mounts_path: str = "/proc/mounts",
) -> bool:
    """Remove a PCI device via sysfs (<dev>/remove) with guardrails.

    Refusals: host bridges and devices on the root-filesystem PCI
    chain are always refused (force does not override either);
    bridges (Header Type 1) and driver-bound devices are refused
    without force. Removal makes the device disappear until a
    rescan or reboot.
    """
    bdf = normalize_bdf(bdf)
    if _refuse_if_rootfs_chain(bdf, "remove this device", sysfs_root,
                               mounts_path):
        return False
    dev_path = device_sysfs_path(bdf, sysfs_root)
    remove_path = os.path.join(dev_path, "remove")
    if not os.path.isdir(dev_path):
        print(f"{bdf}: device not found ({dev_path})")
        return False
    if not os.path.exists(remove_path):
        print(f"{bdf}: remove not supported ({remove_path} missing)")
        return False
    context = get_device_context(bdf, sysfs_root)
    class_code = context.get("class_code")
    if class_code == "0x060000":
        print(f"{bdf}: refusing to remove a host bridge (class 0x060000)")
        return False
    try:
        cfg = read_config(bdf, PCI_CONFIG_SIZE_STD, sysfs_root)
        header_type = cfg[PCI_HEADER_TYPE_OFF] & 0x7F
    except (OSError, ValueError):
        header_type = None
    if header_type == PCI_HEADER_TYPE_BRIDGE and not force:
        print(
            f"{bdf}: refusing to remove a bridge without --force "
            "(all downstream devices would disappear)"
        )
        return False
    if context.get("driver_bound") and not force:
        print(
            f"{bdf}: driver '{context.get('driver')}' is bound; unbind it first "
            "(--unbind-driver) or use --force"
        )
        return False
    warn_if_not_root("PCI device remove")
    if not confirm_action(
        f"Remove PCI device {bdf} from the system? It will disappear "
        "until a rescan or reboot; in-flight I/O will fail.",
        yes,
    ):
        return False
    try:
        write_sysfs_text(remove_path, "1")
    except OSError as exc:
        print(f"Error: remove failed: {exc}", file=sys.stderr)
        return False
    print(f"{bdf}: device removed (rescan or reboot to bring it back)")
    return True


def unbind_driver(
    bdf: str, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> bool:
    """Unbind the current driver from a device (driver/unbind)."""
    bdf = normalize_bdf(bdf)
    context = get_device_context(bdf, sysfs_root)
    if not context.get("exists"):
        print(f"{bdf}: device not found")
        return False
    driver = context.get("driver")
    if not driver:
        print(f"{bdf}: no driver bound; nothing to unbind")
        return False
    unbind_path = os.path.join(
        os.path.dirname(sysfs_root.rstrip("/")), "drivers", driver, "unbind"
    )
    if not os.path.exists(unbind_path):
        print(f"{bdf}: unbind not available ({unbind_path} missing)")
        return False
    warn_if_not_root("Driver unbind")
    if not confirm_action(
        f"Unbind driver '{driver}' from {bdf}? The device will stop "
        "working until a driver is bound again.",
        yes,
    ):
        return False
    try:
        write_sysfs_text(unbind_path, bdf)
    except OSError as exc:
        print(f"Error: unbind failed: {exc}", file=sys.stderr)
        return False
    print(f"{bdf}: driver '{driver}' unbound")
    return True


def bind_driver(
    bdf: str, driver: str, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT
) -> bool:
    """Bind a named driver to a device (drivers/<driver>/bind)."""
    bdf = normalize_bdf(bdf)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", driver or ""):
        print(f"Error: invalid driver name {driver!r}", file=sys.stderr)
        return False
    bind_path = os.path.join(
        os.path.dirname(sysfs_root.rstrip("/")), "drivers", driver, "bind"
    )
    if not os.path.exists(bind_path):
        print(f"{bdf}: bind not available ({bind_path} missing)")
        return False
    warn_if_not_root("Driver bind")
    if not confirm_action(f"Bind driver '{driver}' to {bdf}?", yes):
        return False
    try:
        write_sysfs_text(bind_path, bdf)
    except OSError as exc:
        print(f"Error: bind failed: {exc}", file=sys.stderr)
        return False
    print(f"{bdf}: driver '{driver}' bound")
    return True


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



def _op_read_field(bdf, offset, size, sysfs_root):
    """read_field dispatch that keeps the classic 3-argument call
    shape on the default sysfs root (existing callers/tests patch
    read_field with 3-argument fakes)."""
    if sysfs_root == DEFAULT_SYSFS_ROOT:
        return read_field(bdf, offset, size)
    return read_field(bdf, offset, size, sysfs_root=sysfs_root)


def _op_write_field(bdf, offset, value, size, sysfs_root):
    if sysfs_root == DEFAULT_SYSFS_ROOT:
        return write_field(bdf, offset, value, size)
    return write_field(bdf, offset, value, size, sysfs_root=sysfs_root)


def _op_find_pcie_cap(bdf, sysfs_root):
    if sysfs_root == DEFAULT_SYSFS_ROOT:
        return find_pcie_cap(bdf)
    return find_pcie_cap(bdf, sysfs_root)

# ---------------- special ops ----------------
def link_disable(bdf: str, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT,
                 mounts_path: str = "/proc/mounts") -> bool:
    """Set Link Disable on a Root Port / Downstream Port. Return True on success."""
    bdf = normalize_bdf(bdf)
    if _refuse_if_rootfs_chain(bdf, "disable this link", sysfs_root,
                               mounts_path):
        return False
    cap_off = _op_find_pcie_cap(bdf, sysfs_root)
    if cap_off is None:
        print(f"{bdf}: PCIe capability not found")
        return False

    # Link Disable is only defined for Root Ports and Downstream Ports;
    # check the Device/Port Type instead of guessing from Link Capabilities.
    pcie_cap_reg = _op_read_field(bdf, cap_off + PCIE_CAP_REG_OFF, 2, sysfs_root)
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
    val = _op_read_field(bdf, linkctl_off, 2, sysfs_root)
    _op_write_field(bdf, linkctl_off, val | PCIE_LINK_CTL_DISABLE, 2, sysfs_root)  # read-modify-write

    # Poll Link Status until the Data Link Layer reports the link inactive.
    deadline = time.monotonic() + 1.0
    link_down = False
    while time.monotonic() < deadline:
        try:
            status = _op_read_field(bdf, cap_off + PCIE_LINK_STATUS_OFF, 2, sysfs_root)
        except OSError:
            # The port stopped answering config reads: the link is
            # down (or the port vanished), which is the goal state.
            link_down = True
            break
        if status == 0xFFFF:
            # All-ones is the fabric's "no response" pattern, not a
            # real Link Status (bit 13 would read as DLL active and
            # the poll would time out with a false "still active").
            link_down = True
            break
        if not (status & PCIE_LINK_STATUS_DLL_ACTIVE):
            link_down = True
            break
        time.sleep(0.01)

    ctl = _op_read_field(bdf, linkctl_off, 2, sysfs_root)
    if ctl & PCIE_LINK_CTL_DISABLE:
        print(f"{bdf}: Link disable bit set")
        if link_down:
            print(f"{bdf}: Data Link Layer link inactive (link down)")
            return True
        print(f"{bdf}: Warning: link still active after timeout", file=sys.stderr)
        return False
    print(f"{bdf}: Link disable not supported (bit4 ignored)")
    return False


def hot_reset(bdf: str, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> bool:
    """Trigger Secondary Bus Reset on a PCI-to-PCI bridge. Return True on success."""
    bdf = normalize_bdf(bdf)
    header_type = _op_read_field(bdf, PCI_HEADER_TYPE_OFF, 1, sysfs_root) & 0x7F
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

    val = _op_read_field(bdf, BRIDGE_CONTROL_OFF, 2, sysfs_root)
    _op_write_field(bdf, BRIDGE_CONTROL_OFF, val | BRIDGE_CTL_SBR, 2, sysfs_root)  # assert reset
    print(f"{bdf}: Hot reset asserted")

    time.sleep(1)

    # Re-read before de-asserting: other Bridge Control bits may have
    # changed while reset was asserted; never write back a stale value.
    val = _op_read_field(bdf, BRIDGE_CONTROL_OFF, 2, sysfs_root)
    _op_write_field(bdf, BRIDGE_CONTROL_OFF, val & ~BRIDGE_CTL_SBR, 2, sysfs_root)  # de-assert reset
    print(f"{bdf}: Hot reset de-asserted")

    time.sleep(1)  # allow link retrain / downstream devices to become ready
    print(f"{bdf}: Hot reset complete (verify downstream devices with lspci)")
    return True


def flr(bdf: str, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> bool:
    """Trigger Function Level Reset. Return True on success."""
    bdf = normalize_bdf(bdf)
    cap_off = _op_find_pcie_cap(bdf, sysfs_root)
    if cap_off is None:
        print(f"{bdf}: PCIe capability not found")
        return False

    # FLR support is Device Capabilities (cap+0x04) bit 28.
    devcap = _op_read_field(bdf, cap_off + PCIE_DEV_CAP_OFF, 4, sysfs_root)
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
    val = _op_read_field(bdf, devctl2_off, 2, sysfs_root)
    _op_write_field(bdf, devctl2_off, val | PCIE_DEV_CTL2_FLR, 2, sysfs_root)

    time.sleep(0.1)  # spec: wait at least 100 ms before accessing the function

    # Poll until the function answers config reads again (Vendor ID valid).
    deadline = time.monotonic() + 1.0
    ready = False
    while time.monotonic() < deadline:
        try:
            vendor = _op_read_field(bdf, PCI_VENDOR_ID_OFF, 2, sysfs_root)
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


def do_write(bdf: str, offset_str: str, data_str: str, width: int, yes: bool = False, sysfs_root: str = DEFAULT_SYSFS_ROOT) -> bool:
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
        old = _op_read_field(bdf, offset, width, sysfs_root)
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
    _op_write_field(bdf, offset, data, width, sysfs_root)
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
    base = PCI_CLASS_NAMES.get(classcode, f"Unknown class 0x{classcode:02X}")
    sub = PCI_SUBCLASS_NAMES.get((classcode, subclass))
    if sub:
        extra = ""
        if (classcode, subclass, prog_if) == (0x0C, 0x03, 0x30):
            extra = " / xHCI"
        elif (classcode, subclass, prog_if) == (0x0C, 0x03, 0x20):
            extra = " / EHCI"
        elif (classcode, subclass) == (0x06, 0x04) and prog_if == 0x01:
            extra = " / Subtractive Decode"
        return f"{base} / {sub}{extra}"
    return base


def decode_command(command: int) -> dict:
    return {
        "io_space_enable": _bit(command, 0),
        "memory_space_enable": _bit(command, 1),
        "bus_master_enable": _bit(command, 2),
        "special_cycles_enable": _bit(command, 3),
        "memory_write_and_invalidate_enable": _bit(command, 4),
        "vga_palette_snoop_enable": _bit(command, 5),
        "parity_error_response_enable": _bit(command, 6),
        "serr_enable": _bit(command, 8),
        "fast_back_to_back_enable": _bit(command, 9),
        "interrupt_disable": _bit(command, 10),
    }


DEVSEL_TIMING_NAMES = {0: "Fast", 1: "Medium", 2: "Slow", 3: "Reserved"}


def decode_status(status: int) -> dict:
    devsel = _bits(status, 10, 9)
    return {
        "interrupt_status": _bit(status, 3),
        "capabilities_list": _bit(status, 4),
        "capable_66mhz": _bit(status, 5),
        "fast_back_to_back_capable": _bit(status, 7),
        "master_data_parity_error": _bit(status, 8),
        "devsel_timing": devsel,
        "devsel_timing_name": DEVSEL_TIMING_NAMES[devsel],
        "signaled_target_abort": _bit(status, 11),
        "received_target_abort": _bit(status, 12),
        "received_master_abort": _bit(status, 13),
        "signaled_system_error": _bit(status, 14),
        "detected_parity_error": _bit(status, 15),
    }


def decode_bist(bist: int) -> dict:
    return {
        "completion_code": _bits(bist, 3, 0),
        "start_bist": _bit(bist, 6),
        "bist_capable": _bit(bist, 7),
    }


def decode_rom_bar(value: int) -> dict:
    """Expansion ROM BAR: bit 0 enables decoding, address in bits 31:11."""
    address = value & 0xFFFFF800
    return {
        "value": value,
        "value_hex": f"0x{value:08X}",
        "enabled": _bit(value, 0),
        "address": address,
        "address_hex": f"0x{address:08X}",
        "implemented": value != 0,
    }


def _window(base: int, limit: int) -> Optional[dict]:
    if base > limit:
        return None
    return {
        "base": base,
        "base_hex": f"0x{base:X}",
        "limit": limit,
        "limit_hex": f"0x{limit:X}",
        "size_bytes": limit - base + 1,
    }


def decode_bridge_windows(header: dict) -> dict:
    """Decode Type 1 bridge address windows into address ranges.

    Memory/Prefetchable Base/Limit registers carry address bits
    31:20 (low nibble is the decode-type field); the limit is
    inclusive with low bits set. A window whose base exceeds its
    limit is disabled and reported as None.
    """
    mem_base = (header["memory_base"] & 0xFFF0) << 16
    mem_limit = ((header["memory_limit"] & 0xFFF0) << 16) | 0xFFFFF
    pref_base = ((header["prefetchable_base_upper"] << 32) | ((header["prefetchable_memory_base"] & 0xFFF0) << 16))
    pref_limit = ((header["prefetchable_limit_upper"] << 32) | ((header["prefetchable_memory_limit"] & 0xFFF0) << 16) | 0xFFFFF)
    io_32 = (header["io_base"] & 0x0F) == 0x1
    io_base = ((header["io_base"] & 0xF0) << 8) | ((header["io_base_upper"] << 16) if io_32 else 0)
    io_limit = ((header["io_limit"] & 0xF0) << 8) | 0xFFF | ((header["io_limit_upper"] << 16) if io_32 else 0)
    return {
        "memory": _window(mem_base, mem_limit),
        "prefetchable_memory": _window(pref_base, pref_limit),
        "io": _window(io_base, io_limit),
        "io_32bit_decode": io_32,
        "prefetchable_64bit_decode": (header["prefetchable_memory_base"] & 0x0F) == 0x1,
    }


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
        "command_decoded": decode_command(command),
        "status": status,
        "status_decoded": decode_status(status),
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
        "multifunction": bool(header_type & 0x80),
        "bist": bist,
        "bist_decoded": decode_bist(bist),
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
                            "implemented": bar != 0,
                            "size_bytes": None,
                            "address_end": None,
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
                            "implemented": bar != 0,
                            "size_bytes": None,
                            "address_end": None,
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
                    "implemented": bar != 0,
                    "size_bytes": None,
                    "address_end": None,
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
        header["subsystem_vendor_name"] = lookup_vendor_name(
            subsys_vendor, _default_pci_ids()
        )
        header["subsystem_id"] = subsys_id
        exp_rom, = struct.unpack_from("<I", cfg, 0x30)
        header["expansion_rom_bar"] = exp_rom
        header["expansion_rom"] = decode_rom_bar(exp_rom)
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
        header["expansion_rom"] = decode_rom_bar(exp_rom)
        intr_line, intr_pin, bridge_ctl = struct.unpack_from("<BBH", cfg, 0x3C)
        header["interrupt_line"] = intr_line
        header["interrupt_pin"] = intr_pin
        header["bridge_control"] = bridge_ctl
        header["bridge_control_decoded"] = {
            "parity_error_response_enable": _bit(bridge_ctl, 0),
            "serr_enable": _bit(bridge_ctl, 1),
            "isa_enable": _bit(bridge_ctl, 2),
            "vga_enable": _bit(bridge_ctl, 3),
            "vga_16bit_decode": _bit(bridge_ctl, 4),
            "master_abort_mode": _bit(bridge_ctl, 5),
            "secondary_bus_reset": _bit(bridge_ctl, 6),
            "fast_back_to_back_enable": _bit(bridge_ctl, 7),
            "primary_discard_timer": _bit(bridge_ctl, 8),
            "secondary_discard_timer": _bit(bridge_ctl, 9),
            "discard_timer_status": _bit(bridge_ctl, 10),
            "discard_timer_serr_enable": _bit(bridge_ctl, 11),
        }
        header["secondary_status_decoded"] = decode_status(sec_status)
        header["windows"] = decode_bridge_windows(header)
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
    print(
        f"Vendor: {lookup_vendor_name(header['vendor_id'], _default_pci_ids())} "
        f"(0x{header['vendor_id']:04X})"
    )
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
        if bar.get("size_bytes"):
            rng = bar.get("address_range") or bar["address_hex"]
            print(f"      size {_format_size(bar['size_bytes'])} [{rng}]")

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
    "af": "AF", "agp": "AGP", "ari": "ARI", "ats": "ATS", "cac": "CAC",
    "doe": "DOE", "dpa": "DPA", "dsn": "DSN", "ea": "EA", "eui64": "EUI-64",
    "fpb": "FPB", "gtps": "GT/s", "ht": "HT", "ide": "IDE", "io": "IO",
    "lnr": "LNR", "ltr": "LTR", "mfvc": "MFVC", "mriov": "MR-IOV",
    "msi": "MSI", "msix": "MSI-X", "npem": "NPEM", "pasid": "PASID",
    "pba": "PBA", "pcix": "PCI-X", "pmux": "PMUX", "pri": "PRI",
    "ptm": "PTM", "rcrb": "RCRB", "rom": "ROM", "sata": "SATA",
    "sfi": "SFI", "st": "ST", "vc": "VC", "vpd": "VPD", "vsec": "VSEC",
    "dvsec": "DVSEC", "pl16": "PL16", "pl32": "PL32", "ecrc": "ECRC",
    "gt": "GT", "ns": "ns", "ma": "mA", "x": "X",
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


def print_summary(decoded: dict, system: Optional[dict] = None):
    """Print the short health summary: link, AER, BARs, warnings."""
    device = decoded.get("device", {})
    summary = decoded.get("summary", {})
    print(f"\n<Summary> {device.get('bdf', '')}")
    name_bits = [device.get("vendor_name") or ""]
    if device.get("device_name"):
        name_bits.append(device["device_name"])
    print(f"  Device: {' '.join(b for b in name_bits if b)} ({device.get('class_name', '')})")
    link = summary.get("link") or {}
    if link:
        print(
            f"  Link: {link.get('current_link_speed_name')} x{link.get('negotiated_link_width')} "
            f"(max {link.get('max_link_speed_name')} x{link.get('maximum_link_width')}), "
            f"up={link.get('link_up')}, ~{link.get('current_bandwidth_gbps_approx')} GB/s"
        )
    aer = summary.get("aer") or {}
    if aer:
        print(
            f"  AER: severity={aer.get('severity')}, "
            f"active uncorrectable={aer.get('active_uncorrectable_errors')}, "
            f"active correctable={aer.get('active_correctable_errors')}"
        )
    for bar in summary.get("bars", []):
        size = bar.get("size_bytes")
        size_text = f", {_format_size(size)}" if size else ""
        rng = f" [{bar['address_range']}]" if bar.get("address_range") else ""
        print(f"  BAR{bar['index']}: {bar['kind']} @ {bar['address_hex']}{size_text}{rng}")
    if system and system.get("exists"):
        print(
            f"  Driver: {system.get('driver') or '(none)'}; "
            f"IOMMU group: {system.get('iommu_group')}; NUMA node: {system.get('numa_node')}"
        )
    for warning in summary.get("warnings", []):
        print(f"  ⚠ {warning}")
    if summary.get("healthy", True):
        print("  Status: healthy (no warnings)")


def print_system_context(system: dict):
    """Print sysfs system context lines for dump mode."""
    if not system or not system.get("exists"):
        print("\n<System> (sysfs device directory not found)")
        return
    print("\n<System>")
    print(f"  Driver: {system.get('driver') or '(none)'} (bound={system.get('driver_bound')})")
    print(f"  IOMMU group: {system.get('iommu_group')}")
    print(f"  NUMA node: {system.get('numa_node')}")
    print(
        f"  Link (sysfs): current {system.get('current_link_speed')} "
        f"x{system.get('current_link_width')}, max {system.get('max_link_speed')} "
        f"x{system.get('max_link_width')}"
    )
    print(f"  Power state: {system.get('power_state')}")
    for res in system.get("resources", []):
        if res["size_bytes"]:
            print(
                f"  Resource[{res['index']}]: {res['start_hex']}-{res['end_hex']} "
                f"({res.get('size')}) flags={res['flags_hex']}"
            )


def format_hexdump(cfg: bytes, base: int = 0) -> str:
    """Classic 16-bytes-per-line hex dump with ASCII gutter."""
    lines = []
    for off in range(0, len(cfg), 16):
        chunk = cfg[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:04x}:  {hex_part:<47}  |{ascii_part}|")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simple PCI info dumper and config-space tool (Linux sysfs)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "-s",
        metavar="B:D.F",
        required=False,
        help="Select PCI device by BDF (required except for --topology, "
        "bus --rescan, and two-file --diff)",
    )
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
        help="Output JSON (dump/topology/snapshot/diff modes; watch emits "
        "JSON lines). Cannot be combined with write/reset/remove operations.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print only the short health summary (link, AER, BARs, warnings)",
    )
    parser.add_argument(
        "--hexdump",
        action="store_true",
        help="Print a hex dump of the config space (with --json, adds a hexdump field)",
    )
    parser.add_argument(
        "--topology",
        action="store_true",
        help="Print the PCI topology tree from sysfs (with -s, only that subtree)",
    )
    parser.add_argument(
        "--snapshot",
        metavar="PATH",
        help="Save a JSON snapshot of the device to PATH ('-' for stdout)",
    )
    parser.add_argument(
        "--diff",
        nargs="+",
        metavar="SNAPSHOT",
        help="Diff snapshots: --diff OLD NEW, or --diff OLD with -s to "
        "compare OLD against the current device state",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Poll Link Status/AER and print only changes (see --interval/--count)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Watch poll interval in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=0,
        help="Watch poll count (default: 0 = until interrupted)",
    )
    parser.add_argument(
        "--rescan",
        action="store_true",
        help="Rescan the PCI bus (or below the -s device when given)",
    )
    parser.add_argument(
        "--remove",
        action="store_true",
        help="Remove the device via sysfs (guarded; see --force)",
    )
    parser.add_argument(
        "--unbind-driver",
        action="store_true",
        help="Unbind the currently bound driver from the device",
    )
    parser.add_argument(
        "--bind-driver",
        metavar="DRIVER",
        help="Bind the named driver to the device",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Override remove guardrails for bridges/driver-bound devices "
        "(confirmation still required unless --yes)",
    )
    parser.add_argument(
        "--sysfs-root",
        default=DEFAULT_SYSFS_ROOT,
        help=f"Sysfs PCI devices root (default: {DEFAULT_SYSFS_ROOT})",
    )
    parser.add_argument(
        "--pci-ids",
        metavar="PATH",
        help="Path to a pci.ids file for vendor/device names",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip confirmation prompts for write/reset operations (use with care)",
    )
    args = parser.parse_args()

    write_ops = bool(
        args.w
        or args.link_disable
        or args.hot_reset
        or args.flr
        or args.remove
        or args.unbind_driver
        or args.bind_driver
        or args.rescan
    )
    if args.json and write_ops:
        parser.error(
            "--json is only available in read-only modes; do not combine it with "
            "-w, --link-disable, --hot-reset, --flr, --remove, --unbind-driver, "
            "--bind-driver, or --rescan"
        )
        return 2
    if args.diff and len(args.diff) > 2:
        parser.error("--diff takes one or two snapshot paths")
        return 2
    if args.interval < 0 or args.count < 0:
        parser.error("--interval and --count must be >= 0")
        return 2

    needs_bdf = bool(
        args.v
        or args.w
        or args.link_disable
        or args.hot_reset
        or args.flr
        or args.summary
        or args.hexdump
        or args.snapshot
        or args.watch
        or args.remove
        or args.unbind_driver
        or args.bind_driver
        or (args.diff and len(args.diff) == 1)
        or not (args.topology or args.rescan or args.diff)
    )
    bdf = None
    if args.s is not None:
        try:
            bdf = normalize_bdf(args.s)
        except ValueError as exc:
            parser.error(str(exc))
            return 2
    elif needs_bdf:
        parser.error("-s B:D.F is required for this operation")
        return 2

    sysfs_root = args.sysfs_root
    pci_ids = load_pci_ids(args.pci_ids) if args.pci_ids else _default_pci_ids()

    success = True
    try:
        if args.topology:
            topology = build_topology(sysfs_root)
            if args.json:
                print(json.dumps(topology, indent=2, ensure_ascii=False))
            else:
                print(render_topology(topology, bdf))
            return 0

        if args.diff:
            old_snapshot = load_snapshot(args.diff[0])
            if len(args.diff) == 2:
                new_snapshot = load_snapshot(args.diff[1])
            else:
                new_snapshot = make_snapshot(bdf, sysfs_root=sysfs_root)
            diff = diff_snapshots(old_snapshot, new_snapshot)
            if args.json:
                print(json.dumps(diff, indent=2, ensure_ascii=False))
            else:
                print(render_diff(diff))
            return 0

        if args.watch:
            try:
                watch_device(
                    bdf,
                    interval=args.interval,
                    count=args.count,
                    sysfs_root=sysfs_root,
                    json_lines=args.json,
                )
            except KeyboardInterrupt:
                print("\nWatch stopped.")
            return 0

        if args.snapshot:
            snapshot = make_snapshot(bdf, sysfs_root=sysfs_root)
            if args.snapshot == "-":
                print(json.dumps(snapshot, indent=2, ensure_ascii=False))
            else:
                save_snapshot(snapshot, args.snapshot)
                print(f"Snapshot saved to {args.snapshot}")
                if args.json:
                    print(json.dumps(snapshot, indent=2, ensure_ascii=False))
            return 0

        if args.rescan:
            ok = (
                rescan_device(bdf, args.yes, sysfs_root)
                if bdf
                else rescan_bus(args.yes, sysfs_root)
            )
            return 0 if ok else 1

        if args.remove:
            return 0 if remove_device(bdf, args.yes, args.force, sysfs_root) else 1
        if args.unbind_driver:
            return 0 if unbind_driver(bdf, args.yes, sysfs_root) else 1
        if args.bind_driver:
            return 0 if bind_driver(bdf, args.bind_driver, args.yes, sysfs_root) else 1

        no_action = not (
            args.v or args.w or args.link_disable or args.hot_reset or args.flr
        )
        if args.v or args.json or args.summary or args.hexdump or no_action:
            cfg, read_warnings = read_config_detailed(bdf, sysfs_root)
            decoded = decode_config(cfg, bdf, pci_ids)
            system = get_device_context(bdf, sysfs_root)
            if system.get("exists"):
                enrich_bars_with_resources(decoded["header"], system)
                decoded["summary"] = build_summary(
                    decoded["capabilities"],
                    decoded["extended_capabilities"],
                    decoded["header"],
                )
                decoded["system"] = system
            decoded["warnings"] = read_warnings + decoded.get("warnings", [])
            if args.json:
                if args.hexdump:
                    decoded["hexdump"] = format_hexdump(cfg)
                print(json.dumps(decoded, indent=2, ensure_ascii=False))
            elif args.hexdump:
                print(f"<Config hexdump> {bdf} ({len(cfg)} bytes)")
                print(format_hexdump(cfg))
            elif args.summary:
                print_summary(decoded, system)
            else:
                render_header(decoded["header"])
                print_capabilities(decoded["capabilities"])
                print_extended_capabilities(decoded["extended_capabilities"])
                print_system_context(system)
                print_summary(decoded, system)
                for warning in decoded["warnings"]:
                    print(f"Warning: {warning}", file=sys.stderr)

        if args.w:
            if not do_write(bdf, args.w[0], args.w[1], args.width, args.yes, sysfs_root):
                success = False

        if args.link_disable:
            if not link_disable(bdf, args.yes, sysfs_root):
                success = False

        if args.hot_reset:
            if not hot_reset(bdf, args.yes, sysfs_root):
                success = False

        if args.flr:
            if not flr(bdf, args.yes, sysfs_root):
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
