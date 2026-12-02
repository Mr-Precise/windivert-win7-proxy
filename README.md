
# WinDivert Windows 7 Proxy for zapret2 (`winws2`)

Tiny, dependency-free proxy `WinDivert.dll` that allows `winws2.exe` (`zapret2`) to run on **Windows 7 (x64)** without modifying the `winws2.exe` binary on disk.

## What is the problem?

On Windows 7, `winws2.exe` initializes WinDivert normally (`windivert initialized. capture is started.`), but immediately terminates with:

```text
Cannot init Windows sandbox
```

This happens because `winws2` calls process token/mitigation APIs unsupported on Windows 7.

## How It Works

* All WinDivert.dll exports are resolved via PE Export Forwarding (`WinDivert_orig.*`). The Windows loader binds `winws2.exe` directly to `WinDivert_orig.dll`, so this proxy is never invoked on the packet hot path.
* **Runtime memory patch (Windows 7 only):** On `DLL_PROCESS_ATTACH`, if the OS version is `6.1` (Windows 7), the DLL locates the `"Cannot init Windows sandbox"` string reference inside `winws2.exe` and NOPs out the conditional jump (`JE`) leading to the error branch.

## Usage

1. Rename the original Windows 7 compatible `WinDivert.dll` to **`WinDivert_orig.dll`**.
2. Place the compiled proxy **`WinDivert.dll`** alongside `WinDivert_orig.dll`, `WinDivert64.sys`, and `winws2.exe`.

## Build with CMake (MinGW-w64 or MXE)

Generate a new windivert_proxy.def if necessary:

```bash
# strings -t x winws2.exe | grep "Cannot init"
# sudo apt install mingw-w64-tools

gendef - WinDivert_orig.dll | awk '
BEGIN { print "LIBRARY WinDivert\nEXPORTS" }
/^EXPORTS$/ { in_exports = 1; next }
in_exports && /^[A-Za-z_]/ {
    sub(/@.*/, "", $1)
    print "    " $1 " = WinDivert_orig." $1
}' > windivert_proxy.def
```

Build:

```bash
cmake -B build -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc
cmake --build build
```
