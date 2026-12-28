"""Pure-Python Dalvik DEX structural parser (zero JVM, low RAM).

Reads real DEX headers, type/string/proto/method tables, and class_defs to extract
accurate class hierarchies (class -> superclass, interfaces, package grouping,
method names) across single or multi-DEX Android APKs.
"""

from __future__ import annotations

import struct
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

DEX_MAGIC_PREFIX = b"dex\n"


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    length = len(data)
    while offset < length:
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7
        if shift > 35:
            break
    return result, offset


def _descriptor_to_name(desc: str) -> str:
    if desc.startswith("L") and desc.endswith(";"):
        return desc[1:-1].replace("/", ".")
    return desc


def _package_prefix(class_name: str, depth: int = 3) -> str:
    parts = class_name.split(".")
    if len(parts) <= 1:
        return "(default)"
    return ".".join(parts[: min(depth, len(parts) - 1)])


def _read_dex_string(data: bytes, string_data_off: int) -> str:
    if string_data_off <= 0 or string_data_off >= len(data):
        return ""
    _utf16_len, pos = _read_uleb128(data, string_data_off)
    end = data.find(b"\x00", pos)
    if end == -1:
        end = min(len(data), pos + 512)
    return data[pos:end].decode("utf-8", errors="replace")


def parse_dex_bytes(data: bytes, source_name: str = "classes.dex", max_classes: int = 20000) -> dict[str, Any] | None:
    """Parse structural metadata from a single DEX byte buffer."""
    if len(data) < 112 or not data.startswith(DEX_MAGIC_PREFIX):
        return None

    try:
        (
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            _proto_ids_size,
            _proto_ids_off,
            _field_ids_size,
            _field_ids_off,
            method_ids_size,
            method_ids_off,
            class_defs_size,
            class_defs_off,
        ) = struct.unpack_from("<IIIIIIIIIIII", data, 56)
    except struct.error:
        return None

    version = data[4:7].decode("ascii", errors="ignore")

    # Lazy string lookup cache to keep RAM tiny on huge 10 MB+ DEX files
    str_cache: dict[int, str] = {}

    def get_string(idx: int) -> str:
        if idx < 0 or idx >= string_ids_size:
            return ""
        cached = str_cache.get(idx)
        if cached is not None:
            return cached
        off_ptr = string_ids_off + idx * 4
        if off_ptr + 4 > len(data):
            return ""
        data_off = struct.unpack_from("<I", data, off_ptr)[0]
        val = _read_dex_string(data, data_off)
        if len(str_cache) < 40000:
            str_cache[idx] = val
        return val

    def get_type(idx: int) -> str:
        if idx < 0 or idx >= type_ids_size:
            return ""
        ptr = type_ids_off + idx * 4
        if ptr + 4 > len(data):
            return ""
        str_idx = struct.unpack_from("<I", data, ptr)[0]
        return _descriptor_to_name(get_string(str_idx))

    # Count methods per class directly from method_ids table (fast, no bytecode scan)
    method_counts: Counter[str] = Counter()
    sample_methods: dict[str, list[str]] = defaultdict(list)
    method_limit = min(method_ids_size, 80000)
    for m_idx in range(method_limit):
        m_ptr = method_ids_off + m_idx * 8
        if m_ptr + 8 > len(data):
            break
        class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", data, m_ptr)
        cname = get_type(class_idx)
        if cname:
            method_counts[cname] += 1
            if len(sample_methods[cname]) < 8:
                mname = get_string(name_idx)
                if mname and mname not in ("<init>", "<clinit>"):
                    sample_methods[cname].append(mname)

    pkg_counts: Counter[str] = Counter()
    role_counts: Counter[str] = Counter()
    classes_sample: list[dict[str, Any]] = []
    limit = min(class_defs_size, max_classes)

    for c_idx in range(limit):
        c_ptr = class_defs_off + c_idx * 32
        if c_ptr + 32 > len(data):
            break
        (
            class_idx,
            access_flags,
            superclass_idx,
            _interfaces_off,
            _source_file_idx,
            _annotations_off,
            _class_data_off,
            _static_values_off,
        ) = struct.unpack_from("<IIIIIIII", data, c_ptr)

        class_name = get_type(class_idx)
        if not class_name:
            continue
        super_name = get_type(superclass_idx) if superclass_idx != 0xFFFFFFFF else ""
        pkg_counts[_package_prefix(class_name)] += 1

        # Classify architectural role from naming & superclass
        role = _classify_role(class_name, super_name, access_flags)
        if role:
            role_counts[role] += 1

        if role and not _is_obfuscated_class(class_name):
            classes_sample.append(
                {
                    "name": class_name,
                    "superclass": super_name,
                    "role": role,
                    "method_refs": method_counts.get(class_name, 0),
                    "methods": sample_methods.get(class_name, []),
                }
            )

    classes_sample.sort(key=lambda c: (_ROLE_PRIORITY.get(c["role"], 99), -c["method_refs"]))
    classes_sample = classes_sample[:60]

    return {
        "source": source_name,
        "version": version,
        "string_count": string_ids_size,
        "type_count": type_ids_size,
        "method_count": method_ids_size,
        "class_count": class_defs_size,
        "packages": dict(pkg_counts),
        "roles": dict(role_counts),
        "key_classes": classes_sample,
    }


_ROLE_PRIORITY = {
    "activity": 0,
    "service": 1,
    "provider": 2,
    "receiver": 3,
    "network_client": 4,
    "repository": 5,
    "viewmodel": 6,
    "fragment": 7,
    "ui_adapter": 8,
    "interface": 9,
    "class": 10,
}


def _is_obfuscated_class(class_name: str) -> bool:
    parts = class_name.split(".")
    if len(parts) <= 1:
        return True
    # Common ProGuard/R8 single-letter root packages (e.g. X.0K92, Y.01ab, a.b)
    if len(parts[0]) <= 2 and len(parts) <= 2:
        return True
    return False


def _classify_role(class_name: str, super_name: str, access_flags: int) -> str:
    low_name = class_name.lower()
    low_super = super_name.lower()
    if access_flags & 0x0200:
        return "interface"
    if "activity" in low_super or class_name.endswith("Activity"):
        return "activity"
    if "service" in low_super or class_name.endswith("Service"):
        return "service"
    if "broadcastreceiver" in low_super or class_name.endswith("Receiver"):
        return "receiver"
    if "contentprovider" in low_super or class_name.endswith("Provider"):
        return "provider"
    if "fragment" in low_super or class_name.endswith("Fragment"):
        return "fragment"
    if "viewmodel" in low_super or class_name.endswith("ViewModel"):
        return "viewmodel"
    if class_name.endswith("Repository") or ".repo." in low_name:
        return "repository"
    if class_name.endswith("Api") or class_name.endswith("Client") or "retrofit" in low_super:
        return "network_client"
    if class_name.endswith("Adapter") or "recyclerview.widget.recyclerview$adapter" in low_super:
        return "ui_adapter"
    return ""


def summarize_dex_directory(dex_paths: list[Path], max_key_classes: int = 80) -> dict[str, Any]:
    """Aggregate class/method/package/role architecture across all extracted DEX files."""
    total_classes = 0
    total_methods = 0
    total_strings = 0
    pkg_totals: Counter[str] = Counter()
    role_totals: Counter[str] = Counter()
    key_classes: list[dict[str, Any]] = []
    dex_parsed_count = 0

    for path in sorted(dex_paths):
        if not path.is_file():
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        parsed = parse_dex_bytes(raw, source_name=path.name)
        if not parsed:
            continue
        dex_parsed_count += 1
        total_classes += parsed["class_count"]
        total_methods += parsed["method_count"]
        total_strings += parsed["string_count"]
        pkg_totals.update(parsed["packages"])
        role_totals.update(parsed["roles"])
        for cls in parsed["key_classes"]:
            key_classes.append({**cls, "dex": path.name})

    key_classes.sort(key=lambda c: (_ROLE_PRIORITY.get(c["role"], 99), -c["method_refs"]))

    return {
        "dex_parsed_count": dex_parsed_count,
        "total_classes": total_classes,
        "total_methods": total_methods,
        "total_strings": total_strings,
        "roles": dict(role_totals.most_common()),
        "top_packages": [{"package": p, "classes": c} for p, c in pkg_totals.most_common(40)],
        "key_classes": key_classes[:max_key_classes],
    }
