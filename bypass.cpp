#include <windows.h>
#include <stdio.h>

BYTE origSetWDA[5] = {0};

BOOL WINAPI MySetWindowDisplayAffinity(HWND hwnd, DWORD affinity) {
    return TRUE;
}

void InstallHook(void* target, void* detour, BYTE* original) {
    DWORD old;
    VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &old);
    memcpy(original, target, 5);
    *(BYTE*)target = 0xE9;
    *(DWORD*)((BYTE*)target + 1) = (DWORD)((BYTE*)detour - (BYTE*)target - 5);
    VirtualProtect(target, 5, old, &old);
}

void InstallAllHooks() {
    FILE* f = fopen("C:\\dll_log.txt", "a");
    if (f) { fprintf(f, "InstallAllHooks called\n"); fclose(f); }

    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) {
        FILE* f2 = fopen("C:\\dll_log.txt", "a");
        if (f2) { fprintf(f2, "user32.dll not found!\n"); fclose(f2); }
        return;
    }
    void* pSWDA = (void*)GetProcAddress(u32, "SetWindowDisplayAffinity");
    if (pSWDA) {
        InstallHook(pSWDA, (void*)MySetWindowDisplayAffinity, origSetWDA);
        FILE* f3 = fopen("C:\\dll_log.txt", "a");
        if (f3) { fprintf(f3, "Hook installed on SetWindowDisplayAffinity\n"); fclose(f3); }
    }
}

bool IsTargetProcess() {
    wchar_t* cmdLine = GetCommandLineW();
    if (!cmdLine) return false;
    wchar_t buf[512] = {0};
    for (int i = 0; i < 511 && cmdLine[i]; i++)
        buf[i] = (cmdLine[i] >= L'A' && cmdLine[i] <= L'Z') ? cmdLine[i] + 32 : cmdLine[i];
    return wcsstr(buf, L"javaw") != NULL ||
           wcsstr(buf, L"browserlock") != NULL;
}

static DWORD WINAPI ThreadProc(LPVOID) {
    Sleep(300);
    InstallAllHooks();
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        FILE* f = fopen("C:\\dll_log.txt", "a");
        if (f) {
            fprintf(f, "DLL loaded into: %s\n", GetCommandLineA());
            fclose(f);
        }
        if (!IsTargetProcess()) return TRUE;
        DisableThreadLibraryCalls(hModule);
        CreateThread(NULL, 0, ThreadProc, NULL, 0, NULL);
    }
    return TRUE;
}
