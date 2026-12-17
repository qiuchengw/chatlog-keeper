"""Read-only WeChat 4.x master-key scanner (Windows, stdlib only).

Derived from Solo's embedded scanner (algorithm reference:
anpingjing/wechat-chatlog-decrypt-export, MIT path A) and kept dependency-free.
This module never prints or writes the passphrase; the CLI keeps the returned
hex string inside the same process and hands it to the existing verified key
cache. Windows APIs are bound lazily so importing this module stays safe on
other platforms.
"""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import re
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed

PAGE_SIZE = 4096
KEY_SIZE = 32
SALT_SIZE = 16
KDF_ITER = 256000
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
TH32CS_SNAPPROCESS = 0x00000002
STUB_SUFFIX = b"\x00" * 10 + b"\x20" + b"\x00" * 7 + b"\x2f" + b"\x00" * 7
MOV_RDX = b"\x48\xba"
PATTERN = re.compile(
    rb"\x48\xba(.{8}).{3,8}?\x48\xba(.{8}).{3,8}?"
    rb"\x48\xba(.{8}).{3,8}?\x48\xba(.{8}).{3,8}?\x48\x85\xc0",
    re.DOTALL,
)


class ScanError(Exception):
    """Short machine-readable scan failure code (never includes key data)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


_wintypes = None
_kernel32 = None
_PROCESSENTRY32W = None
_MBI64 = None


def _init_windows_api():
    global _wintypes, _kernel32, _PROCESSENTRY32W, _MBI64
    if _kernel32 is not None:
        return _kernel32

    from ctypes import wintypes

    _wintypes = wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class MBI64(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_ulonglong),
            ("AllocationBase", ctypes.c_ulonglong),
            ("AllocationProtect", wintypes.DWORD),
            ("__alignment1", wintypes.DWORD),
            ("RegionSize", ctypes.c_ulonglong),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("__alignment2", wintypes.DWORD),
        ]

    _kernel32 = kernel32
    _PROCESSENTRY32W = PROCESSENTRY32W
    _MBI64 = MBI64
    return kernel32


def _enum_weixin_processes(kernel32, process_entry):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    entries = []
    try:
        pe = process_entry()
        pe.dwSize = ctypes.sizeof(process_entry)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            entries.append((pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile))
            ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        kernel32.CloseHandle(snap)
    weixin = [(pid, ppid) for pid, ppid, name in entries if name.lower() == "weixin.exe"]
    weixin_pids = {pid for pid, _ in weixin}
    roots = [pid for pid, ppid in weixin if ppid not in weixin_pids]
    root_set = set(roots)
    others = [pid for pid, _ in weixin if pid not in root_set]
    return roots + others


def _process_image_path(kernel32, handle):
    buf = ctypes.create_unicode_buffer(32768)
    size = _wintypes.DWORD(len(buf))
    if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return buf.value
    return ""


def _find_weixin_dll(weixin_exe):
    root = os.path.dirname(weixin_exe)
    if not root or not os.path.isdir(root):
        return None
    candidates = []
    direct = os.path.join(root, "Weixin.dll")
    if os.path.isfile(direct):
        candidates.append(((0,), direct))
    try:
        for name in os.listdir(root):
            if not re.fullmatch(r"\d+(?:\.\d+)+", name):
                continue
            path = os.path.join(root, name, "Weixin.dll")
            if os.path.isfile(path):
                ver = tuple(int(x) for x in name.split("."))
                candidates.append((ver, path))
    except OSError:
        return None
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _extract_xor_keys(dll_path):
    keys = []
    seen = set()
    chunk_size = 8 * 1024 * 1024
    overlap = 128
    try:
        total = os.path.getsize(dll_path)
        with open(dll_path, "rb") as handle:
            offset = 0
            while offset < total:
                handle.seek(offset)
                data = handle.read(chunk_size + overlap)
                if not data:
                    break
                pos = 0
                limit = min(chunk_size, total - offset)
                while pos < limit:
                    idx = data.find(MOV_RDX, pos)
                    if idx < 0 or idx >= limit:
                        break
                    match = PATTERN.match(data, idx)
                    if match:
                        key = b"".join(match.group(i) for i in range(1, 5))
                        if len(key) == KEY_SIZE and key not in seen:
                            seen.add(key)
                            keys.append(key)
                        pos = idx + len(match.group(0))
                    else:
                        pos = idx + 1
                offset += chunk_size
    except OSError:
        raise ScanError("weixin_dll_unreadable") from None
    return keys


def _is_readable_protect(protect):
    if protect & 0x100:  # PAGE_GUARD
        return False
    page = protect & 0xFF
    return page in (0x02, 0x04, 0x08, 0x20, 0x40, 0x80)


def _read_memory(kernel32, handle, address, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buf, size, ctypes.byref(got)
    )
    if not ok or got.value == 0:
        return None
    return buf.raw[: got.value]


def _looks_like_key(value):
    if len(value) != KEY_SIZE:
        return False
    if len(set(value)) < 15:
        return False
    if sum(32 <= byte <= 126 for byte in value) > 24:
        return False
    return value not in (b"\x00" * KEY_SIZE, b"\xff" * KEY_SIZE)


def _collect_raw_candidates(kernel32, mbi_type, handle):
    candidates = []
    seen = set()
    mbi = mbi_type()
    address = 0
    max_address = 0x7FFFFFFFFFFF
    while address < max_address:
        if not kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)
        ):
            break
        region_size = mbi.RegionSize
        if region_size <= 0:
            break
        if (
            mbi.State == MEM_COMMIT
            and mbi.Type == MEM_PRIVATE
            and _is_readable_protect(mbi.Protect)
        ):
            base = mbi.BaseAddress
            remaining = region_size
            pos = 0
            chunk_size = 4 * 1024 * 1024
            while pos < remaining:
                take = min(chunk_size, remaining - pos)
                read_len = min(take + 64, remaining - pos)
                data = _read_memory(kernel32, handle, base + pos, read_len)
                if data:
                    search_pos = 0
                    while True:
                        idx = data.find(STUB_SUFFIX, search_pos)
                        if idx < 0:
                            break
                        search_pos = idx + 1
                        if idx < 6:
                            continue
                        offset = idx - 6
                        if offset + 8 > len(data):
                            continue
                        ptr = struct.unpack_from("<Q", data, offset)[0]
                        if ptr < 0x10000 or ptr > max_address:
                            continue
                        raw = _read_memory(kernel32, handle, ptr, KEY_SIZE)
                        if not raw or len(raw) != KEY_SIZE:
                            continue
                        if _looks_like_key(raw) and raw not in seen:
                            seen.add(raw)
                            candidates.append(raw)
                pos += chunk_size
        address = mbi.BaseAddress + region_size
    return candidates


def _verify_candidate(passphrase, page):
    salt = page[:SALT_SIZE]
    key = hashlib.pbkdf2_hmac("sha512", passphrase, salt, KDF_ITER, dklen=KEY_SIZE)
    mac_salt = bytes(byte ^ 0x3A for byte in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", key, mac_salt, 2, dklen=KEY_SIZE)
    digest = hmac.new(
        mac_key,
        page[SALT_SIZE : PAGE_SIZE - 80 + 16] + struct.pack("<I", 1),
        hashlib.sha512,
    ).digest()
    return hmac.compare_digest(digest, page[PAGE_SIZE - 64 : PAGE_SIZE])


def _collect_oracles(data_root):
    accounts = []
    try:
        names = os.listdir(data_root)
    except OSError:
        raise ScanError("data_root_missing") from None
    for name in names:
        if not name.startswith("wxid_"):
            continue
        db_root = os.path.join(data_root, name, "db_storage")
        for rel in ("contact/contact.db", "message/message_0.db", "session/session.db"):
            path = os.path.join(db_root, rel)
            try:
                if not os.path.isfile(path) or os.path.getsize(path) < PAGE_SIZE:
                    continue
                with open(path, "rb") as handle:
                    page = handle.read(PAGE_SIZE)
                if len(page) != PAGE_SIZE or page.startswith(b"SQLite format 3\x00"):
                    continue
                mtime = os.path.getmtime(path)
                accounts.append((mtime, page))
                break
            except OSError:
                continue
    accounts.sort(key=lambda item: item[0], reverse=True)
    return [page for _, page in accounts]


def _verify_candidates(raw_candidates, xor_keys, oracles):
    passphrases = []
    seen = set()
    for raw in raw_candidates:
        for xor_key in xor_keys:
            passphrase = bytes(a ^ b for a, b in zip(raw, xor_key))
            if passphrase not in seen:
                seen.add(passphrase)
                passphrases.append(passphrase)
    workers = max(1, min(16, os.cpu_count() or 1))
    executor = ThreadPoolExecutor(max_workers=workers)
    futures = {}
    try:
        for passphrase in passphrases:
            for page in oracles:
                future = executor.submit(_verify_candidate, passphrase, page)
                futures[future] = passphrase
        for future in as_completed(futures):
            if future.result():
                return futures[future]
        return None
    finally:
        for future in futures:
            future.cancel()
        try:
            executor.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            executor.shutdown(wait=False)


def scan_master_passphrase(data_root: str) -> str:
    """Scan the running WeChat client read-only and return the 64-char hex master passphrase.

    Raises ``ScanError`` with a short machine-readable code on failure. The
    returned passphrase is never printed or written by this module.
    """
    if not isinstance(data_root, str) or not data_root.strip() or not os.path.isdir(data_root):
        raise ScanError("data_root_missing")
    if os.name != "nt":
        raise ScanError("unsupported_platform")
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise ScanError("python_not_64bit")

    kernel32 = _init_windows_api()
    pids = _enum_weixin_processes(kernel32, _PROCESSENTRY32W)
    if not pids:
        raise ScanError("no_weixin_process")
    oracles = _collect_oracles(data_root)
    if not oracles:
        raise ScanError("no_oracle_db")

    opened_any = False
    weixin_exe = ""
    dll_path = None
    xor_keys = None
    for pid in pids:
        handle = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
        )
        if not handle:
            continue
        try:
            opened_any = True
            if not weixin_exe:
                weixin_exe = _process_image_path(kernel32, handle)
            raw_candidates = _collect_raw_candidates(kernel32, _MBI64, handle)
        finally:
            kernel32.CloseHandle(handle)
        if not raw_candidates or not weixin_exe:
            continue
        if dll_path is None:
            dll_path = _find_weixin_dll(weixin_exe)
            if not dll_path:
                raise ScanError("weixin_dll_not_found")
            xor_keys = _extract_xor_keys(dll_path)
            if not xor_keys:
                raise ScanError("xor_key_not_found")
        passphrase = _verify_candidates(raw_candidates, xor_keys, oracles)
        if passphrase is not None:
            return passphrase.hex()
    if not opened_any:
        raise ScanError("weixin_access_denied")
    raise ScanError("no_key_candidate")
