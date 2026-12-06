#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

/*
 * Workaround shim for rustc 1.98.1 (x86_64-pc-windows-gnu) process-exit deadlock
 * on instant-exit version queries (--version / -V / -vV).
 * For all actual compilations, forwards the exact untouched command line to real rustc.exe.
 */
static const wchar_t *REAL_RUSTC =
    L"C:\\Users\\leejh87\\.rustup\\toolchains\\stable-x86_64-pc-windows-gnu\\bin\\rustc.exe";

static const wchar_t *skip_arg0(const wchar_t *cmd) {
    const wchar_t *p = cmd;
    while (*p == L' ' || *p == L'\t') p++;
    if (*p == L'"') {
        p++;
        while (*p && *p != L'"') p++;
        if (*p == L'"') p++;
    } else {
        while (*p && *p != L' ' && *p != L'\t') p++;
    }
    while (*p == L' ' || *p == L'\t') p++;
    return p;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && (wcscmp(argv[1], L"--version") == 0 || wcscmp(argv[1], L"-V") == 0)) {
        fputs("rustc 1.98.1 (48a229cea 2026-09-01)\n", stdout);
        fflush(stdout);
        Sleep(50);
        return 0;
    }
    if ((argc == 2 && (wcscmp(argv[1], L"-vV") == 0 || wcscmp(argv[1], L"-Vv") == 0)) ||
        (argc == 3 && ((wcscmp(argv[1], L"--version") == 0 && wcscmp(argv[2], L"--verbose") == 0) ||
                       (wcscmp(argv[1], L"-v") == 0 && wcscmp(argv[2], L"-V") == 0)))) {
        fputs("rustc 1.98.1 (48a229cea 2026-09-01)\n"
              "binary: rustc\n"
              "commit-hash: 48a229ceaefd4985c50990b14116b6d856af0985\n"
              "commit-date: 2026-09-01\n"
              "host: x86_64-pc-windows-gnu\n"
              "release: 1.98.1\n"
              "LLVM version: 22.1.8\n", stdout);
        fflush(stdout);
        Sleep(50);
        return 0;
    }

    const wchar_t *tail = skip_arg0(GetCommandLineW());
    size_t buf_len = wcslen(REAL_RUSTC) + wcslen(tail) + 16;
    wchar_t *full_cmd = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, buf_len * sizeof(wchar_t));
    if (!full_cmd) return 1;

    if (*tail) {
        swprintf(full_cmd, buf_len, L"\"%ls\" %ls", REAL_RUSTC, tail);
    } else {
        swprintf(full_cmd, buf_len, L"\"%ls\"", REAL_RUSTC);
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    if (!CreateProcessW(REAL_RUSTC, full_cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "rustc_gnu_shim: CreateProcessW failed (%lu)\n", GetLastError());
        HeapFree(GetProcessHeap(), 0, full_cmd);
        return 1;
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    HeapFree(GetProcessHeap(), 0, full_cmd);
    return (int)exit_code;
}
