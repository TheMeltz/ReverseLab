"""Deep static analysis pipeline for Android APK / DEX packages."""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from rlab.config import get_lab_root, get_tools_bin_dir, get_tools_dir
from rlab.core.db import record_run
from rlab.core.project import Project, compute_hashes, utc_now_iso
from rlab.core.tools import resolve_binary
from rlab.pipelines.axml import summarize_android_manifest

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}")
IP_RE = re.compile(rb"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
PERM_RE = re.compile(rb"android\.permission\.[A-Z0-9_]+")
# Matches Java/Dalvik class descriptors like Lcom/bytedance/foo/Bar;
DEX_CLASS_RE = re.compile(rb"L([a-z][a-z0-9_]*(?:/[a-z0-9_]+){1,4})/[A-Z][A-Za-z0-9_$]*;")

BOILERPLATE_DOMAINS = (
    "apache.org",
    "w3.org",
    "xml.org",
    "xmlpull.org",
    "schemas.android.com",
    "javax.xml",
    "iptc.org",
    "example.com",
    "example.org",
    "example.net",
    "ns.adobe.com",
    "purl.org",
    "openxmlformats.org",
    "json-schema.org",
    "schemas.microsoft.com",
    "localhost",
    "127.0.0.1",
)

DANGEROUS_PERMISSIONS = {
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.CALL_PHONE",
    "android.permission.CAMERA",
    "android.permission.GET_ACCOUNTS",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.RECEIVE_MMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SEND_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.WRITE_CONTACTS",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.WRITE_SETTINGS",
}

ANDROID_KEYWORDS = (
    b"DexClassLoader",
    b"InMemoryDexClassLoader",
    b"PathClassLoader",
    b"Runtime.getRuntime",
    b"ProcessBuilder",
    b"System.loadLibrary",
    b"SecretKeySpec",
    b"Cipher.getInstance",
    b"MessageDigest",
    b"Base64",
    b"WebView",
    b"addJavascriptInterface",
    b"SmsManager",
    b"AccessibilityService",
    b"su -c",
    b"password",
    b"api_key",
    b"bearer ",
)
ANDROID_KEYWORDS_RE = tuple(re.compile(re.escape(kw), re.IGNORECASE) for kw in ANDROID_KEYWORDS)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def is_valid_ipv4(raw: str) -> bool:
    """Validate real IPv4 addresses and reject version strings / OIDs / loopback noise."""
    parts = raw.split(".")
    if len(parts) != 4:
        return False
    # Reject leading zeros like 01 or 001 (commonly versions or formatting artifacts)
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return False
    try:
        ip = ipaddress.IPv4Address(raw)
    except ipaddress.AddressValueError:
        return False
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return False
    # Very common software version / OID prefixes (e.g. 1.0.x.y, 1.3.6.1, 2.5.4.x)
    octets = [int(p) for p in parts]
    if octets[0] == 0:
        return False
    if octets[0] == 1 and raw not in ("1.1.1.1", "1.0.0.1"):
        return False
    if octets[0] == 2 and octets[1] <= 5:
        return False
    return True


def _is_boilerplate_host(host: str) -> bool:
    h = host.lower().strip(".")
    if not h or "." not in h and h != "localhost":
        return True
    for bad in BOILERPLATE_DOMAINS:
        if h == bad or h.endswith("." + bad):
            return True
    return False


def _clean_url(raw: str) -> str:
    return raw.rstrip(".,;:)'\"]>\\")


def _safe_extract_member(zf: zipfile.ZipFile, member: str, dest_root: Path) -> Path | None:
    """Extract a single ZIP member safely, preventing zip-slip path traversal."""
    normalized = Path(member)
    if normalized.is_absolute() or ".." in normalized.parts:
        return None
    target = (dest_root / normalized).resolve()
    if dest_root.resolve() not in target.parents:
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    with zf.open(member, "r") as src, target.open("wb") as out:
        shutil.copyfileobj(src, out)
    return target


def _run_optional_tool(args: list[str], timeout: int = 120, env: dict[str, str] | None = None) -> tuple[bool, str]:
    if not shutil.which(args[0]):
        return False, ""
    try:
        proc = subprocess.run(
            args,
            text=True,
            capture_output=True,
            timeout=timeout,
            env=env,
            check=False,
        )
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode == 0, output[:4000]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def _read_elf_machine(path: Path) -> str:
    if not shutil.which("readelf"):
        return "unknown"
    try:
        proc = subprocess.run(
            ["readelf", "-h", str(path)],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        for line in (proc.stdout or "").splitlines():
            if "Machine:" in line:
                return line.split("Machine:", 1)[1].strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def _scan_yara_on_files(files: list[Path], root: Path | None = None) -> list[dict[str, str]]:
    if not shutil.which("yara") or not files:
        return []
    rules_dir = get_tools_dir(root or get_lab_root()) / "rules"
    if not rules_dir.is_dir():
        return []
    rule_files = sorted([*rules_dir.glob("*.yar"), *rules_dir.glob("*.yara")])
    seen: set[tuple[str, str, str]] = set()
    hits: list[dict[str, str]] = []
    def _add_hits(output: str, rule_file: Path, valid_names: set[str]) -> None:
        for line in (output or "").splitlines():
            parts = line.split(maxsplit=1)
            if len(parts) != 2:
                continue
            target_name = Path(parts[1].strip()).name
            if target_name not in valid_names:
                continue
            key = (parts[0], rule_file.name, target_name)
            if key not in seen:
                seen.add(key)
                hits.append({"rule": parts[0], "file": rule_file.name, "target": target_name})

    # One YARA process per rule file using --scan-list, instead of O(rules * files)
    # processes. Output format is unchanged: "<rule> <path>".
    batch_size = 32
    with tempfile.TemporaryDirectory(prefix="rlab_yara_") as tmpdir:
        list_file = Path(tmpdir) / "targets.txt"
        for rf in rule_files:
            for i in range(0, len(files), batch_size):
                batch = files[i : i + batch_size]
                valid_names = {t.name for t in batch}
                list_file.write_text("\n".join(str(t) for t in batch) + "\n", encoding="utf-8")
                try:
                    proc = subprocess.run(
                        ["yara", "-w", "--scan-list", str(rf), str(list_file)],
                        text=True,
                        capture_output=True,
                        timeout=30,
                        check=False,
                    )
                    if proc.returncode != 0 and "--scan-list" in (proc.stderr or ""):
                        # Older YARA without --scan-list: fall back to one target per call.
                        for target in batch:
                            try:
                                single = subprocess.run(
                                    ["yara", "-w", str(rf), str(target)],
                                    text=True,
                                    capture_output=True,
                                    timeout=15,
                                    check=False,
                                )
                                _add_hits(single.stdout, rf, {target.name})
                            except (OSError, subprocess.TimeoutExpired):
                                continue
                        continue
                    _add_hits(proc.stdout, rf, valid_names)
                except (OSError, subprocess.TimeoutExpired):
                    continue
    return hits


def _scan_bytes_indicators(
    data: bytes,
    url_counts: Counter[str],
    domain_counts: Counter[str],
    boilerplate_urls: set[str],
    ip_counts: Counter[str],
    perms: set[str],
    keywords: set[str],
    pkg_counts: Counter[str] | None = None,
) -> None:
    for m in URL_RE.findall(data):
        raw_url = _clean_url(m.decode("ascii", errors="ignore"))
        try:
            host = (urlparse(raw_url).hostname or "").lower()
        except ValueError:
            continue
        if _is_boilerplate_host(host):
            boilerplate_urls.add(raw_url)
        else:
            url_counts[raw_url] += 1
            domain_counts[host] += 1

    for m in IP_RE.findall(data):
        ip_str = m.decode("ascii", errors="ignore")
        if is_valid_ipv4(ip_str):
            ip_counts[ip_str] += 1

    for m in PERM_RE.findall(data):
        perms.add(m.decode("ascii", errors="ignore"))

    for kw, pat in zip(ANDROID_KEYWORDS, ANDROID_KEYWORDS_RE):
        if pat.search(data):
            keywords.add(kw.decode("ascii"))

    if pkg_counts is not None:
        for m in DEX_CLASS_RE.findall(data):
            parts = m.decode("ascii", errors="ignore").split("/")
            prefix = ".".join(parts[:3]) if len(parts) >= 3 else ".".join(parts)
            pkg_counts[prefix] += 1


def run_mobile_analysis(
    project: Project,
    sample_override: Path | None = None,
    run_decompilers: bool = True,
    root: Path | None = None,
) -> dict[str, Any]:
    """Extract and inspect decompressed DEX, manifest, signing info, and native .so libs."""
    sample = sample_override or project.primary_sample
    if sample is None or not sample.is_file():
        raise FileNotFoundError(f"Amostra não encontrada no projeto '{project.slug}'.")
    if not zipfile.is_zipfile(sample):
        raise ValueError(f"O arquivo '{sample.name}' não é um pacote ZIP/APK válido.")

    extract_root = project.extracted_dir / "apk_contents"
    extract_root.mkdir(parents=True, exist_ok=True)

    url_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    boilerplate_urls: set[str] = set()
    ip_counts: Counter[str] = Counter()
    perms: set[str] = set()
    keywords: set[str] = set()
    pkg_counts: Counter[str] = Counter()

    dex_files: list[dict[str, Any]] = []
    extracted_paths_for_yara: list[Path] = []
    native_libs: list[dict[str, Any]] = []
    signing_files: list[str] = []
    abis: set[str] = set()
    has_manifest = False
    manifest_summary: dict[str, Any] | None = None

    max_entry_scan = 20 * 1024 * 1024  # 20 MiB cap per entry

    with zipfile.ZipFile(sample, "r") as zf:
        names = zf.namelist()
        has_manifest = "AndroidManifest.xml" in names

        for name in names:
            if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF")):
                signing_files.append(name)

            is_dex = name.endswith(".dex")
            is_so = name.startswith("lib/") and name.endswith(".so")
            is_meta = name in ("AndroidManifest.xml", "resources.arsc") or name.startswith("assets/")

            if is_dex or is_meta:
                try:
                    info = zf.getinfo(name)
                    if info.file_size <= max_entry_scan:
                        blob = zf.read(name)
                        if name == "AndroidManifest.xml":
                            manifest_summary = summarize_android_manifest(blob)
                            if manifest_summary:
                                perms.update(manifest_summary["declared_permissions"])
                        _scan_bytes_indicators(
                            blob,
                            url_counts,
                            domain_counts,
                            boilerplate_urls,
                            ip_counts,
                            perms,
                            keywords,
                            pkg_counts=pkg_counts if is_dex else None,
                        )
                        if is_dex:
                            extracted = _safe_extract_member(zf, name, extract_root)
                            if extracted:
                                extracted_paths_for_yara.append(extracted)
                                dex_files.append(
                                    {
                                        "name": name,
                                        "size_bytes": extracted.stat().st_size,
                                        "entropy": _shannon_entropy(blob[: 1024 * 1024]),
                                        "sha256": compute_hashes(extracted)["sha256"],
                                    }
                                )
                except (OSError, zipfile.BadZipFile, RuntimeError):
                    pass

            elif is_so:
                parts = Path(name).parts
                if len(parts) >= 3:
                    abis.add(parts[1])
                extracted = _safe_extract_member(zf, name, extract_root)
                if extracted:
                    extracted_paths_for_yara.append(extracted)
                    so_blob = extracted.read_bytes()[: 4 * 1024 * 1024]
                    _scan_bytes_indicators(
                        so_blob,
                        url_counts,
                        domain_counts,
                        boilerplate_urls,
                        ip_counts,
                        perms,
                        keywords,
                    )
                    native_libs.append(
                        {
                            "name": name,
                            "abi": parts[1] if len(parts) >= 3 else "unknown",
                            "size_bytes": extracted.stat().st_size,
                            "entropy": _shannon_entropy(so_blob[: 1024 * 1024]),
                            "sha256": compute_hashes(extracted)["sha256"],
                            "machine": _read_elf_machine(extracted),
                        }
                    )

    lab_root = root or get_lab_root()
    tools_bin = get_tools_bin_dir(lab_root)
    env = os.environ.copy()
    env["PATH"] = f"{tools_bin}:{env.get('PATH', '')}"
    env.setdefault("_JAVA_OPTIONS", "-Xmx1536m")

    apktool_bin = resolve_binary("apktool", tools_bin)
    jadx_bin = resolve_binary("jadx", tools_bin)
    yara_bin = resolve_binary("yara", tools_bin)

    tooling_status: dict[str, Any] = {
        "apktool": {"available": apktool_bin is not None, "ran": False, "ok": False, "output_dir": ""},
        "jadx": {"available": jadx_bin is not None, "ran": False, "ok": False, "output_dir": ""},
        "yara": {"available": yara_bin is not None, "ran": False, "hits": 0},
    }

    yara_hits = _scan_yara_on_files(extracted_paths_for_yara, root=lab_root)
    if tooling_status["yara"]["available"]:
        tooling_status["yara"]["ran"] = True
        tooling_status["yara"]["hits"] = len(yara_hits)

    if run_decompilers and has_manifest:
        if apktool_bin:
            apktool_out = project.extracted_dir / "apktool"
            ok, msg = _run_optional_tool(
                [apktool_bin, "d", "-s", "-f", "-o", str(apktool_out), str(sample)],
                timeout=300,
                env=env,
            )
            tooling_status["apktool"].update({"ran": True, "ok": ok, "output_dir": str(apktool_out), "log": msg})
            manifest_xml = apktool_out / "AndroidManifest.xml"
            if manifest_xml.is_file():
                _scan_bytes_indicators(
                    manifest_xml.read_bytes(),
                    url_counts,
                    domain_counts,
                    boilerplate_urls,
                    ip_counts,
                    perms,
                    keywords,
                )

        if jadx_bin:
            jadx_out = project.extracted_dir / "jadx"
            ok, msg = _run_optional_tool(
                [jadx_bin, "--no-res", "--threads-count", "2", "-d", str(jadx_out), str(sample)],
                timeout=300,
                env=env,
            )
            tooling_status["jadx"].update({"ran": True, "ok": ok, "output_dir": str(jadx_out), "log": msg})

    all_perms = sorted(perms)
    dangerous_perms = [p for p in all_perms if p in DANGEROUS_PERMISSIONS]
    other_perms = [p for p in all_perms if p not in DANGEROUS_PERMISSIONS]

    top_domains = [{"domain": d, "count": c} for d, c in domain_counts.most_common(30)]
    top_urls = [u for u, _ in url_counts.most_common(50)]
    top_ips = [{"ip": ip, "count": c} for ip, c in ip_counts.most_common(30)]
    top_packages = [{"package": p, "classes": c} for p, c in pkg_counts.most_common(25)]

    is_likely_split_base = has_manifest and len(dex_files) > 0 and len(native_libs) == 0

    now = utc_now_iso()
    result: dict[str, Any] = {
        "project": project.slug,
        "sample_name": sample.name,
        "timestamp": now,
        "has_android_manifest": has_manifest,
        "manifest": manifest_summary,
        "is_likely_split_base": is_likely_split_base,
        "signing_files": sorted(signing_files),
        "dex_count": len(dex_files),
        "dex_total_bytes": sum(d["size_bytes"] for d in dex_files),
        "dex_files": dex_files,
        "top_packages": top_packages,
        "native_lib_count": len(native_libs),
        "abis": sorted(abis),
        "native_libs": native_libs,
        "permissions_found": all_perms,
        "dangerous_permissions": dangerous_perms,
        "other_permissions": other_perms,
        "top_domains": top_domains,
        "urls": top_urls,
        "boilerplate_url_count": len(boilerplate_urls),
        "ipv4": [item["ip"] for item in top_ips],
        "ipv4_ranked": top_ips,
        "keywords": sorted(keywords),
        "yara_hits": yara_hits,
        "tooling": tooling_status,
    }

    project.analysis_dir.mkdir(parents=True, exist_ok=True)
    out_path = project.analysis_dir / "mobile.json"
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    record_run(
        project_slug=project.slug,
        kind="mobile",
        status="ok",
        created_at=now,
        command=f"mobile {sample.name}",
        output_path=str(out_path),
        root=root,
    )
    return result
