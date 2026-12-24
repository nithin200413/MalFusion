"""The two Windows interfaces Guard uses: the registry and the system DLLs.

Everything else imports them from here. On another system they are replaced by an empty registry in memory and by DLLs whose
functions fail with OSError, so the parts without Windows calls can be tested anywhere. Guard itself runs on Windows only."""

import ctypes
import sys

WINDOWS = sys.platform == "win32"


class FakeRegistry:
    """The part of `winreg` that Guard uses, kept in memory."""
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE = "HKCU", "HKLM"
    KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, KEY_WOW64_32KEY = 1, 2, 256, 512
    REG_SZ, REG_BINARY, REG_DWORD = 1, 3, 4

    class Key:
        def __init__(self, values):
            self.values = values

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    def __init__(self):
        self.keys = {}

    def CreateKey(self, root, path):
        parts = path.lower().split("\\")
        for end in range(1, len(parts) + 1):  # Windows creates the keys above it as well
            values = self.keys.setdefault((root, "\\".join(parts[:end])), {})
        return self.Key(values)

    def OpenKey(self, root, path, _reserved=0, _access=1):
        if (root, path.lower()) not in self.keys:
            raise FileNotFoundError(path)
        return self.Key(self.keys[root, path.lower()])

    def DeleteKey(self, root, path):
        if self.keys.pop((root, path.lower()), None) is None:
            raise FileNotFoundError(path)

    def SetValueEx(self, key, name, _reserved, kind, value):
        key.values[name] = (value, kind)

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name]

    def DeleteValue(self, key, name):
        if key.values.pop(name, None) is None:
            raise FileNotFoundError(name)

    def QueryInfoKey(self, key):
        return 0, len(key.values), 0

    def EnumValue(self, key, index):
        name = list(key.values)[index]
        return (name, *key.values[name])


class _NoDll:
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)

        def missing(*_args):
            raise OSError(f"{name} exists on Windows only")
        setattr(self, name, missing)
        return missing


class _NoDlls:
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        setattr(self, name, _NoDll())
        return getattr(self, name)


if WINDOWS:
    import winreg
    windll = ctypes.windll
else:
    winreg, windll = FakeRegistry(), _NoDlls()
