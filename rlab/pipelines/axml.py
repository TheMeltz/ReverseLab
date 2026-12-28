"""Zero-dependency pure-Python parser for Android binary XML (AXML) manifests.

Extracts real package metadata, SDK versions, security flags, declared permissions,
exported components, and intent-filter deep links without needing apktool/JVM.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

# Android binary XML chunk types
RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_RESOURCE_MAP_TYPE = 0x0180
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

# StringPool flags
UTF8_FLAG = 1 << 8

# Attribute value types
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
MAX_STRING_POOL = 100_000


@dataclass
class _XmlElement:
    tag: str
    attrs: dict[str, Any] = field(default_factory=dict)
    children: list[_XmlElement] = field(default_factory=list)


def _decode_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    val = data[offset]
    offset += 1
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset]
        offset += 1
    return val, offset


def _decode_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if val & 0x8000:
        low = struct.unpack_from("<H", data, offset)[0]
        offset += 2
        val = ((val & 0x7FFF) << 16) | low
    return val, offset


def _parse_string_pool(data: bytes, offset: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or offset + 28 > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_pos = offset + 28
    base = offset + strings_start

    strings: list[str] = []
    for i in range(min(string_count, MAX_STRING_POOL)):
        pos_ptr = offsets_pos + i * 4
        if pos_ptr + 4 > offset + chunk_size:
            break
        str_off = struct.unpack_from("<I", data, pos_ptr)[0]
        pos = base + str_off
        if pos >= offset + chunk_size:
            strings.append("")
            continue
        try:
            if is_utf8:
                _char_len, pos = _decode_utf8_len(data, pos)
                byte_len, pos = _decode_utf8_len(data, pos)
                raw = data[pos : pos + byte_len]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _decode_utf16_len(data, pos)
                raw = data[pos : pos + char_len * 2]
                strings.append(raw.decode("utf-16le", errors="replace"))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _get_str(pool: list[str], idx: int) -> str:
    if 0 <= idx < len(pool):
        return pool[idx]
    return ""


def parse_axml_tree(data: bytes) -> _XmlElement | None:
    """Parse binary AndroidManifest.xml into a lightweight element tree."""
    if len(data) < 8:
        return None
    root_type, root_header_size, root_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE:
        return None

    limit = min(len(data), root_size) if root_size >= 8 else len(data)
    offset = root_header_size
    pool: list[str] = []
    stack: list[_XmlElement] = []
    root_el: _XmlElement | None = None

    while offset + 8 <= limit:
        ctype, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8 or offset + chunk_size > len(data):
            break

        if ctype == RES_STRING_POOL_TYPE:
            pool = _parse_string_pool(data, offset, chunk_size)
        elif ctype == RES_XML_START_ELEMENT_TYPE and chunk_size >= 36:
            ext_off = offset + header_size
            if ext_off + 20 <= offset + chunk_size:
                _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                    "<IIHHH", data, ext_off
                )
                tag = _get_str(pool, name_idx)
                attrs: dict[str, Any] = {}
                cur_attr = ext_off + attr_start
                stride = attr_size if attr_size >= 20 else 20
                for _ in range(attr_count):
                    if cur_attr + 20 > offset + chunk_size:
                        break
                    _ans, aname_idx, araw_idx, _val_size, _res0, val_type, val_data = struct.unpack_from(
                        "<IIIHBBI", data, cur_attr
                    )
                    attr_name = _get_str(pool, aname_idx)
                    if attr_name:
                        if val_type == TYPE_STRING:
                            attrs[attr_name] = _get_str(pool, val_data) or _get_str(pool, araw_idx)
                        elif val_type == TYPE_INT_BOOLEAN:
                            attrs[attr_name] = val_data != 0
                        elif val_type == TYPE_INT_DEC:
                            # Signed 32-bit int
                            attrs[attr_name] = struct.unpack("<i", struct.pack("<I", val_data))[0]
                        elif val_type == TYPE_INT_HEX:
                            attrs[attr_name] = f"0x{val_data:x}"
                        elif araw_idx != 0xFFFFFFFF:
                            attrs[attr_name] = _get_str(pool, araw_idx)
                        else:
                            attrs[attr_name] = val_data
                    cur_attr += stride

                el = _XmlElement(tag=tag, attrs=attrs)
                if stack:
                    stack[-1].children.append(el)
                elif root_el is None:
                    root_el = el
                stack.append(el)
        elif ctype == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()

        offset += chunk_size

    return root_el


def summarize_android_manifest(data: bytes) -> dict[str, Any] | None:
    """Return structured security & architectural metadata from binary AndroidManifest.xml."""
    root = parse_axml_tree(data)
    if root is None or root.tag != "manifest":
        return None

    manifest_info: dict[str, Any] = {
        "package": str(root.attrs.get("package", "")),
        "version_name": str(root.attrs.get("versionName", "")),
        "version_code": root.attrs.get("versionCode"),
        "min_sdk": None,
        "target_sdk": None,
        "compile_sdk": root.attrs.get("compileSdkVersion"),
        "security_flags": {
            "debuggable": False,
            "allow_backup": None,
            "uses_cleartext_traffic": None,
            "test_only": False,
            "extract_native_libs": None,
            "network_security_config": False,
        },
        "declared_permissions": [],
        "components": {tag: {"total": 0, "exported": []} for tag in ("activity", "service", "receiver", "provider")},
        "deep_links": [],
    }

    declared_perms: set[str] = set()
    deep_links: set[str] = set()

    for child in root.children:
        if child.tag == "uses-sdk":
            manifest_info["min_sdk"] = child.attrs.get("minSdkVersion")
            manifest_info["target_sdk"] = child.attrs.get("targetSdkVersion")
        elif child.tag in ("uses-permission", "uses-permission-sdk-23"):
            perm_name = child.attrs.get("name")
            if isinstance(perm_name, str) and perm_name:
                declared_perms.add(perm_name)
        elif child.tag == "application":
            flags = manifest_info["security_flags"]
            if "debuggable" in child.attrs:
                flags["debuggable"] = bool(child.attrs["debuggable"])
            if "allowBackup" in child.attrs:
                flags["allow_backup"] = bool(child.attrs["allowBackup"])
            if "usesCleartextTraffic" in child.attrs:
                flags["uses_cleartext_traffic"] = bool(child.attrs["usesCleartextTraffic"])
            if "testOnly" in child.attrs:
                flags["test_only"] = bool(child.attrs["testOnly"])
            if "extractNativeLibs" in child.attrs:
                flags["extract_native_libs"] = bool(child.attrs["extractNativeLibs"])
            if "networkSecurityConfig" in child.attrs:
                flags["network_security_config"] = True

            for comp in child.children:
                if comp.tag not in COMPONENT_TAGS:
                    continue
                bucket = "activity" if comp.tag == "activity-alias" else comp.tag
                manifest_info["components"][bucket]["total"] += 1

                comp_name = str(comp.attrs.get("name", ""))
                has_intent_filter = any(c.tag == "intent-filter" for c in comp.children)
                exported_attr = comp.attrs.get("exported")
                is_exported = bool(exported_attr) if isinstance(exported_attr, bool) else has_intent_filter

                if is_exported and comp_name:
                    manifest_info["components"][bucket]["exported"].append(comp_name)

                # Extract intent-filter deep links (scheme://host)
                for sub in comp.children:
                    if sub.tag == "intent-filter":
                        for item in sub.children:
                            if item.tag == "data":
                                scheme = item.attrs.get("scheme")
                                host = item.attrs.get("host")
                                path = item.attrs.get("pathPrefix") or item.attrs.get("path") or ""
                                if isinstance(scheme, str) and scheme:
                                    link = f"{scheme}://{host or '*'}{path}"
                                    deep_links.add(link)

    manifest_info["declared_permissions"] = sorted(declared_perms)
    for bucket in manifest_info["components"].values():
        bucket["exported"] = sorted(set(bucket["exported"]))[:40]
        bucket["exported_count"] = len(bucket["exported"])
    manifest_info["deep_links"] = sorted(deep_links)[:40]
    return manifest_info
