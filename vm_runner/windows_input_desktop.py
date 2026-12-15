"""Inspect the input desktop from the current Windows user session."""

import ctypes
from ctypes import wintypes


def input_desktop():
    user = ctypes.WinDLL("user32", use_last_error=True)
    user.OpenInputDesktop.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    user.OpenInputDesktop.restype = wintypes.HANDLE
    user.GetUserObjectInformationW.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    user.GetUserObjectInformationW.restype = wintypes.BOOL
    user.CloseDesktop.argtypes = (wintypes.HANDLE,)
    user.CloseDesktop.restype = wintypes.BOOL

    desktop = user.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
    if not desktop:
        raise OSError("Interactive desktop is locked or unavailable")
    try:
        name = ctypes.create_unicode_buffer(256)
        size = wintypes.DWORD()
        if not user.GetUserObjectInformationW(
            desktop, 2, name, ctypes.sizeof(name), ctypes.byref(size)
        ):
            raise OSError("Cannot inspect input desktop")
        return name.value
    finally:
        user.CloseDesktop(desktop)


if __name__ == "__main__":
    print(input_desktop())
