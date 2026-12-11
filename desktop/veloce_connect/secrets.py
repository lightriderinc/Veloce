"""Connector secrets (Splunk HEC token, Sentinel client secret).

Lookup order for a secret:
  1. the environment variable named in the config (for CI and services)
  2. the secret stored with `veloce-connect secret set <name>`

Stored secrets are encrypted with Windows DPAPI for the current user, so
only that Windows account on that machine can read them. On Linux and
macOS they are written to a file readable by the owner only (mode 0600).
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Dict, Optional

SECRET_NAMES = ("splunk_token", "sentinel_client_secret", "r2_secret_access_key")


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    entropy_bytes = b"lightrider-veloce-connect"
    entropy_buffer = ctypes.create_string_buffer(entropy_bytes, len(entropy_bytes))
    entropy = DATA_BLOB(len(entropy_bytes), ctypes.cast(entropy_buffer, ctypes.POINTER(ctypes.c_char)))
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if protect:
        ok = crypt32.CryptProtectData(ctypes.byref(blob_in), "veloce-connect", ctypes.byref(entropy), None, None,
                                      CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, ctypes.byref(entropy), None, None,
                                        CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(blob_out))
    if not ok:
        raise OSError(f"DPAPI {'protect' if protect else 'unprotect'} failed (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


class SecretStore:
    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "secrets.json"

    def _load(self) -> Dict[str, Dict[str, str]]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def _save(self, data: Dict[str, Dict[str, str]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
        os.replace(tmp, self.path)

    def set(self, name: str, value: str) -> str:
        if name not in SECRET_NAMES:
            raise ValueError(f"unknown secret {name}; use one of {', '.join(SECRET_NAMES)}")
        if not value:
            raise ValueError("empty secret")
        data = self._load()
        if sys.platform == "win32":
            data[name] = {"scheme": "dpapi", "value": base64.b64encode(_dpapi(value.encode("utf-8"), True)).decode("ascii")}
            scheme = "Windows DPAPI (current user)"
        else:
            data[name] = {"scheme": "plain-0600", "value": value}
            scheme = "owner-only file"
        self._save(data)
        return scheme

    def get(self, name: str) -> Optional[str]:
        entry = self._load().get(name)
        if not entry:
            return None
        if entry.get("scheme") == "dpapi":
            if sys.platform != "win32":
                raise OSError("this secret was stored with Windows DPAPI and can only be read on that Windows account")
            return _dpapi(base64.b64decode(entry["value"]), False).decode("utf-8")
        return entry.get("value")

    def clear(self, name: str) -> bool:
        data = self._load()
        if name in data:
            del data[name]
            self._save(data)
            return True
        return False


def resolve(store: SecretStore, name: str, env_var: Optional[str]) -> str:
    if env_var and os.environ.get(env_var):
        return os.environ[env_var]
    return store.get(name) or ""
