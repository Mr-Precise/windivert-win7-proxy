/*
 * WinDivert Windows 7 Proxy for zapret2 (winws2)
 * PE export forwarder and runtime sandbox check bypass.
 *
 * Copyright (c) 2026 Precise
 * SPDX-License-Identifier: MIT
 * Repository: https://github.com/Mr-Precise/windivert-win7-proxy
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static int is_windows_7(void)
{
    OSVERSIONINFOEXW osvi;
    DWORDLONG cond_mask = 0;

    ZeroMemory(&osvi, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    osvi.dwMajorVersion = 6;
    osvi.dwMinorVersion = 1;

    VER_SET_CONDITION(cond_mask, VER_MAJORVERSION, VER_EQUAL);
    VER_SET_CONDITION(cond_mask, VER_MINORVERSION, VER_EQUAL);

    return VerifyVersionInfoW(&osvi, VER_MAJORVERSION | VER_MINORVERSION, cond_mask) != FALSE;
}

static int mem_eq(const BYTE *a, const BYTE *b, SIZE_T len)
{
    SIZE_T i;
    for (i = 0; i < len; i++)
    {
        if (a[i] != b[i])
        {
            return 0;
        }
    }
    return 1;
}

static BYTE *find_bytes(BYTE *start, SIZE_T size, const BYTE *needle, SIZE_T needle_len)
{
    SIZE_T i;
    if (size < needle_len)
    {
        return NULL;
    }

    for (i = 0; i <= size - needle_len; i++)
    {
        if (mem_eq(start + i, needle, needle_len))
        {
            return start + i;
        }
    }
    return NULL;
}

static void nop_bytes(BYTE *addr, SIZE_T len)
{
    DWORD old_prot;
    SIZE_T i;

    if (VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, &old_prot))
    {
        for (i = 0; i < len; i++)
        {
            addr[i] = 0x90;
        }
        VirtualProtect(addr, len, old_prot, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), addr, len);
    }
}

static void patch_sandbox_check(void)
{
    static const char target_str[] = "Cannot init Windows sandbox";
    BYTE *base = (BYTE *)GetModuleHandleW(NULL);
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_SECTION_HEADER *sec;
    BYTE *str_addr = NULL;
    WORD i;

    if (!base)
    {
        return;
    }

    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    {
        return;
    }

    nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
    {
        return;
    }

    sec = IMAGE_FIRST_SECTION(nt);

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
        {
            str_addr = find_bytes(
                base + sec[i].VirtualAddress,
                sec[i].Misc.VirtualSize,
                (const BYTE *)target_str,
                sizeof(target_str) - 1
            );
            if (str_addr)
            {
                break;
            }
        }
    }

    if (!str_addr)
    {
        return;
    }

    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)
        {
            BYTE *code = base + sec[i].VirtualAddress;
            SIZE_T code_size = sec[i].Misc.VirtualSize;
            SIZE_T offset;

            for (offset = 16; offset + 7 <= code_size; offset++)
            {
                BYTE *p = code + offset;
                if ((p[0] == 0x48 || p[0] == 0x4C) && p[1] == 0x8D && (p[2] & 0xC7) == 0x05)
                {
                    INT32 rel = *(INT32 *)(p + 3);
                    if ((p + 7 + rel) == str_addr)
                    {
                        SIZE_T back;
                        for (back = 2; back <= 32; back++)
                        {
                            BYTE *j = p - back;

                            /* Short JE (74 rel8) jumping directly to LEA */
                            if (j[0] == 0x74 && (j + 2 + (INT8)j[1]) == p)
                            {
                                nop_bytes(j, 2);
                                return;
                            }

                            /* Near JE (0F 84 rel32) jumping directly to LEA */
                            if (back >= 6 && j[0] == 0x0F && j[1] == 0x84)
                            {
                                INT32 jrel = *(INT32 *)(j + 2);
                                if ((j + 6 + jrel) == p)
                                {
                                    nop_bytes(j, 6);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)reserved;

    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hinst);
        if (is_windows_7())
        {
            patch_sandbox_check();
        }
    }
    return TRUE;
}
