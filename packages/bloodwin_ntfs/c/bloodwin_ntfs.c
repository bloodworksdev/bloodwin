#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * bloodwin_ntfs.c
 * Thin, auditable, zero-third-party Windows NTFS/Win32 shim (kernel32 + advapi32).
 * Provides:
 * - Exclusive / share-mode file lock handles for ERROR_SHARING_VIOLATION testing
 * - Direct DeleteFileW / MoveFileExW probing with exact Win32 error codes
 * - Automatic \\?\ extended-length (>260 char) directory & file operations
 * - Exact 100-ns FILETIME restoration (SetFileTime)
 * - Read-only LongPathsEnabled registry check
 * - Zero-admin NTFS mount-point junctions (POSIX atomic symlink fallback on Linux/macOS)
 */

enum {
    BWN_OK = 0,
    BWN_ERR_INVALID_ARG = -1,
    BWN_ERR_UTF16 = -2,
    BWN_ERR_BUFFER_TOO_SMALL = -3,
    BWN_ERR_FILE_IO = -4,
    BWN_ERR_REPARSE = -5,
    BWN_ERR_NOT_REPARSE = -6,
    BWN_ERR_UNSUPPORTED = -100
};

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <stdlib.h>

#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003L
#endif

#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4
#endif

#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT 0x000900A8
#endif

typedef struct {
    DWORD ReparseTag;
    WORD  ReparseDataLength;
    WORD  Reserved;
    WORD  SubstituteNameOffset;
    WORD  SubstituteNameLength;
    WORD  PrintNameOffset;
    WORD  PrintNameLength;
    WCHAR PathBuffer[1];
} BWN_MOUNT_POINT_REPARSE_BUFFER;

static int bwn_has_nul(const uint8_t* ptr, size_t len) {
    if (!ptr && len > 0) return 1;
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] == 0) return 1;
    }
    return 0;
}

static wchar_t* bwn_utf8_to_wide_raw(const uint8_t* ptr, size_t len, int* out_chars) {
    if (!ptr || len == 0 || len > (size_t)0x3fffffff) return NULL;
    if (bwn_has_nul(ptr, len)) return NULL;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char*)ptr, (int)len, NULL, 0);
    if (needed <= 0) return NULL;
    wchar_t* buf = (wchar_t*)calloc((size_t)needed + 1, sizeof(wchar_t));
    if (!buf) return NULL;
    int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char*)ptr, (int)len, buf, needed);
    if (written <= 0) {
        free(buf);
        return NULL;
    }
    buf[written] = L'\0';
    if (out_chars) *out_chars = written;
    return buf;
}

/* Converts a UTF-8 path to UTF-16, promoting long paths (>= 240 chars) or forced-extended paths to \\?\. */
static wchar_t* bwn_utf8_to_wide_path(const uint8_t* ptr, size_t len, int force_extended) {
    int wlen = 0;
    wchar_t* raw = bwn_utf8_to_wide_raw(ptr, len, &wlen);
    if (!raw) return NULL;

    if (wlen >= 4 && raw[0] == L'\\' && raw[1] == L'\\' && (raw[2] == L'?' || raw[2] == L'.') && raw[3] == L'\\') {
        return raw;
    }

    if (!force_extended && wlen < 240) {
        return raw;
    }

    for (int i = 0; i < wlen; ++i) {
        if (raw[i] == L'/') raw[i] = L'\\';
    }

    if (wlen >= 2 && raw[0] == L'\\' && raw[1] == L'\\') {
        size_t total = (size_t)wlen + 6;
        wchar_t* ext = (wchar_t*)calloc(total + 1, sizeof(wchar_t));
        if (!ext) {
            free(raw);
            return NULL;
        }
        memcpy(ext, L"\\\\?\\UNC\\", 8 * sizeof(wchar_t));
        memcpy(ext + 8, raw + 2, (size_t)(wlen - 2) * sizeof(wchar_t));
        ext[total] = L'\0';
        free(raw);
        return ext;
    }

    if (wlen >= 3 && raw[1] == L':' && raw[2] == L'\\') {
        size_t total = (size_t)wlen + 4;
        wchar_t* ext = (wchar_t*)calloc(total + 1, sizeof(wchar_t));
        if (!ext) {
            free(raw);
            return NULL;
        }
        memcpy(ext, L"\\\\?\\", 4 * sizeof(wchar_t));
        memcpy(ext + 4, raw, (size_t)wlen * sizeof(wchar_t));
        ext[total] = L'\0';
        free(raw);
        return ext;
    }

    return raw;
}

static int32_t bwn_wide_to_utf8(const wchar_t* wptr, int wlen, uint8_t* out_ptr, size_t out_cap, uint64_t* out_len) {
    if (wlen <= 0) {
        if (out_len) *out_len = 0;
        return BWN_OK;
    }
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wptr, wlen, NULL, 0, NULL, NULL);
    if (needed <= 0) return BWN_ERR_UTF16;
    if ((size_t)needed > out_cap) return BWN_ERR_BUFFER_TOO_SMALL;
    int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wptr, wlen, (char*)out_ptr, (int)out_cap, NULL, NULL);
    if (written <= 0) return BWN_ERR_UTF16;
    if (out_len) *out_len = (uint64_t)written;
    return BWN_OK;
}

int32_t bwn_is_windows(void) { return 1; }
int32_t bwn_host_platform(void) { return 1; }

int32_t bwn_check_long_paths_enabled(void) {
    DWORD val = 0;
    DWORD sz = sizeof(val);
    LONG st = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\FileSystem",
        L"LongPathsEnabled",
        RRF_RT_REG_DWORD,
        NULL,
        &val,
        &sz
    );
    if (st != ERROR_SUCCESS) return -1;
    return val ? 1 : 0;
}

int32_t bwn_set_file_filetime(const uint8_t* path_ptr, size_t path_len, uint64_t filetime_ticks) {
    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 0);
    if (!wpath) return BWN_ERR_UTF16;

    HANDLE hFile = CreateFileW(
        wpath,
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );
    free(wpath);
    if (hFile == INVALID_HANDLE_VALUE) return BWN_ERR_FILE_IO;

    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(filetime_ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(filetime_ticks >> 32);

    BOOL ok = SetFileTime(hFile, NULL, NULL, &ft);
    CloseHandle(hFile);
    return ok ? BWN_OK : BWN_ERR_FILE_IO;
}

int32_t bwn_create_junction(
    const uint8_t* link_ptr,
    size_t link_len,
    const uint8_t* target_ptr,
    size_t target_len
) {
    wchar_t* wlink = bwn_utf8_to_wide_path(link_ptr, link_len, 0);
    wchar_t* wtarget = bwn_utf8_to_wide_raw(target_ptr, target_len, NULL);
    if (!wlink || !wtarget) {
        free(wlink);
        free(wtarget);
        return BWN_ERR_UTF16;
    }

    wchar_t full_target[32768];
    DWORD full_len = GetFullPathNameW(wtarget, 32768, full_target, NULL);
    free(wtarget);
    if (full_len == 0 || full_len >= 32000) {
        free(wlink);
        return BWN_ERR_INVALID_ARG;
    }

    /* Strip leading \\?\ if GetFullPathNameW returned one so \??\ isn't doubled. */
    const wchar_t* clean_target = full_target;
    size_t clean_len = (size_t)full_len;
    if (clean_len >= 4 && wcsncmp(clean_target, L"\\\\?\\", 4) == 0) {
        clean_target += 4;
        clean_len -= 4;
    }

    DWORD attrs = GetFileAttributesW(wlink);
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (!RemoveDirectoryW(wlink)) {
                free(wlink);
                return BWN_ERR_REPARSE;
            }
        } else {
            free(wlink);
            return BWN_ERR_REPARSE;
        }
    }

    if (!CreateDirectoryW(wlink, NULL)) {
        free(wlink);
        return BWN_ERR_FILE_IO;
    }

    HANDLE hDir = CreateFileW(
        wlink,
        GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );
    if (hDir == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(wlink);
        free(wlink);
        return BWN_ERR_FILE_IO;
    }

    size_t sub_chars = 4 + clean_len;
    size_t print_chars = clean_len;
    size_t sub_bytes = sub_chars * sizeof(wchar_t);
    size_t print_bytes = print_chars * sizeof(wchar_t);
    size_t data_bytes = 8 + sub_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t);
    size_t total_bytes = 8 + data_bytes;

    BWN_MOUNT_POINT_REPARSE_BUFFER* buf = (BWN_MOUNT_POINT_REPARSE_BUFFER*)calloc(1, total_bytes);
    if (!buf) {
        CloseHandle(hDir);
        RemoveDirectoryW(wlink);
        free(wlink);
        return BWN_ERR_REPARSE;
    }

    buf->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    buf->ReparseDataLength = (WORD)data_bytes;
    buf->Reserved = 0;
    buf->SubstituteNameOffset = 0;
    buf->SubstituteNameLength = (WORD)sub_bytes;
    buf->PrintNameOffset = (WORD)(sub_bytes + sizeof(wchar_t));
    buf->PrintNameLength = (WORD)print_bytes;

    memcpy(buf->PathBuffer, L"\\??\\", 4 * sizeof(wchar_t));
    memcpy(buf->PathBuffer + 4, clean_target, clean_len * sizeof(wchar_t));
    buf->PathBuffer[sub_chars] = L'\0';
    memcpy(buf->PathBuffer + sub_chars + 1, clean_target, clean_len * sizeof(wchar_t));
    buf->PathBuffer[sub_chars + 1 + print_chars] = L'\0';

    DWORD returned = 0;
    BOOL ok = DeviceIoControl(
        hDir,
        FSCTL_SET_REPARSE_POINT,
        buf,
        (DWORD)total_bytes,
        NULL,
        0,
        &returned,
        NULL
    );

    free(buf);
    CloseHandle(hDir);
    if (!ok) {
        RemoveDirectoryW(wlink);
        free(wlink);
        return BWN_ERR_REPARSE;
    }
    free(wlink);
    return BWN_OK;
}

int32_t bwn_read_junction_target(
    const uint8_t* link_ptr,
    size_t link_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len
) {
    if (!out_len) return BWN_ERR_INVALID_ARG;
    *out_len = 0;

    wchar_t* wlink = bwn_utf8_to_wide_path(link_ptr, link_len, 0);
    if (!wlink) return BWN_ERR_UTF16;

    DWORD attrs = GetFileAttributesW(wlink);
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        free(wlink);
        return BWN_ERR_NOT_REPARSE;
    }

    HANDLE hDir = CreateFileW(
        wlink,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        NULL
    );
    free(wlink);
    if (hDir == INVALID_HANDLE_VALUE) return BWN_ERR_FILE_IO;

    uint8_t raw[16384];
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(
        hDir,
        FSCTL_GET_REPARSE_POINT,
        NULL,
        0,
        raw,
        (DWORD)sizeof(raw),
        &returned,
        NULL
    );
    CloseHandle(hDir);
    if (!ok || returned < 16) return BWN_ERR_REPARSE;

    const BWN_MOUNT_POINT_REPARSE_BUFFER* buf = (const BWN_MOUNT_POINT_REPARSE_BUFFER*)raw;
    if (buf->ReparseTag != IO_REPARSE_TAG_MOUNT_POINT) return BWN_ERR_NOT_REPARSE;

    const wchar_t* target_w = NULL;
    int target_chars = 0;
    if (buf->PrintNameLength > 0) {
        target_w = (const wchar_t*)((const uint8_t*)buf->PathBuffer + buf->PrintNameOffset);
        target_chars = (int)(buf->PrintNameLength / sizeof(wchar_t));
    } else if (buf->SubstituteNameLength > 0) {
        target_w = (const wchar_t*)((const uint8_t*)buf->PathBuffer + buf->SubstituteNameOffset);
        target_chars = (int)(buf->SubstituteNameLength / sizeof(wchar_t));
        if (target_chars >= 4 && wcsncmp(target_w, L"\\??\\", 4) == 0) {
            target_w += 4;
            target_chars -= 4;
        }
    } else {
        return BWN_ERR_REPARSE;
    }

    return bwn_wide_to_utf8(target_w, target_chars, out_ptr, out_cap, out_len);
}

/* Opens an existing file with explicit Windows dwShareMode (0=exclusive, 1=read, 3=read|write, 7=all). */
int32_t bwn_open_lock(
    const uint8_t* path_ptr,
    size_t path_len,
    uint32_t share_mode,
    uint64_t* handle_out,
    uint32_t* win32_err_out
) {
    if (!handle_out || !win32_err_out) return BWN_ERR_INVALID_ARG;
    *handle_out = 0;
    *win32_err_out = 0;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 0);
    if (!wpath) return BWN_ERR_UTF16;

    DWORD mask = 0;
    if (share_mode & 1u) mask |= FILE_SHARE_READ;
    if (share_mode & 2u) mask |= FILE_SHARE_WRITE;
    if (share_mode & 4u) mask |= FILE_SHARE_DELETE;

    HANDLE hFile = CreateFileW(
        wpath,
        GENERIC_READ | GENERIC_WRITE,
        mask,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    DWORD err = GetLastError();
    free(wpath);
    if (hFile == INVALID_HANDLE_VALUE) {
        *win32_err_out = (uint32_t)err;
        return BWN_ERR_FILE_IO;
    }
    *handle_out = (uint64_t)(uintptr_t)hFile;
    return BWN_OK;
}

int32_t bwn_close_lock(uint64_t handle) {
    if (handle == 0) return BWN_OK;
    HANDLE hFile = (HANDLE)(uintptr_t)handle;
    return CloseHandle(hFile) ? BWN_OK : BWN_ERR_FILE_IO;
}

int32_t bwn_try_delete(const uint8_t* path_ptr, size_t path_len, uint32_t* win32_err_out) {
    if (!win32_err_out) return BWN_ERR_INVALID_ARG;
    *win32_err_out = 0;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 0);
    if (!wpath) return BWN_ERR_UTF16;

    BOOL ok = DeleteFileW(wpath);
    DWORD err = ok ? 0 : GetLastError();
    free(wpath);
    *win32_err_out = (uint32_t)err;
    return ok ? BWN_OK : BWN_ERR_FILE_IO;
}

int32_t bwn_try_rename(
    const uint8_t* from_ptr,
    size_t from_len,
    const uint8_t* to_ptr,
    size_t to_len,
    int32_t replace_existing,
    uint32_t* win32_err_out
) {
    if (!win32_err_out) return BWN_ERR_INVALID_ARG;
    *win32_err_out = 0;

    wchar_t* wfrom = bwn_utf8_to_wide_path(from_ptr, from_len, 0);
    wchar_t* wto = bwn_utf8_to_wide_path(to_ptr, to_len, 0);
    if (!wfrom || !wto) {
        free(wfrom);
        free(wto);
        return BWN_ERR_UTF16;
    }

    DWORD flags = replace_existing ? MOVEFILE_REPLACE_EXISTING : 0;
    BOOL ok = MoveFileExW(wfrom, wto, flags);
    DWORD err = ok ? 0 : GetLastError();
    free(wfrom);
    free(wto);
    *win32_err_out = (uint32_t)err;
    return ok ? BWN_OK : BWN_ERR_FILE_IO;
}

int32_t bwn_mkdir_long(const uint8_t* path_ptr, size_t path_len, uint32_t* win32_err_out) {
    if (!win32_err_out) return BWN_ERR_INVALID_ARG;
    *win32_err_out = 0;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 1);
    if (!wpath) return BWN_ERR_UTF16;

    size_t total_len = wcslen(wpath);
    size_t start = 0;
    if (total_len >= 8 && wcsncmp(wpath, L"\\\\?\\UNC\\", 8) == 0) {
        start = 8;
        int slashes = 0;
        while (start < total_len && slashes < 2) {
            if (wpath[start] == L'\\') ++slashes;
            ++start;
        }
    } else if (total_len >= 7 && wcsncmp(wpath, L"\\\\?\\", 4) == 0 && wpath[5] == L':' && wpath[6] == L'\\') {
        start = 7;
    } else if (total_len >= 3 && wpath[1] == L':' && wpath[2] == L'\\') {
        start = 3;
    }

    for (size_t i = start; i <= total_len; ++i) {
        if (wpath[i] == L'\\' || wpath[i] == L'\0') {
            if (i > start) {
                wchar_t saved = wpath[i];
                wpath[i] = L'\0';
                if (!CreateDirectoryW(wpath, NULL)) {
                    DWORD err = GetLastError();
                    if (err != ERROR_ALREADY_EXISTS) {
                        *win32_err_out = (uint32_t)err;
                        free(wpath);
                        return BWN_ERR_FILE_IO;
                    }
                }
                wpath[i] = saved;
            }
        }
    }

    free(wpath);
    return BWN_OK;
}

int32_t bwn_write_file_long(
    const uint8_t* path_ptr,
    size_t path_len,
    const uint8_t* data_ptr,
    size_t data_len,
    uint32_t* win32_err_out
) {
    if (!win32_err_out) return BWN_ERR_INVALID_ARG;
    *win32_err_out = 0;
    if (!data_ptr && data_len > 0) return BWN_ERR_INVALID_ARG;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 1);
    if (!wpath) return BWN_ERR_UTF16;

    HANDLE hFile = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        *win32_err_out = (uint32_t)GetLastError();
        free(wpath);
        return BWN_ERR_FILE_IO;
    }

    size_t offset = 0;
    int32_t rc = BWN_OK;
    while (offset < data_len) {
        size_t rem = data_len - offset;
        DWORD chunk = (DWORD)(rem > 65536 ? 65536 : rem);
        DWORD written = 0;
        if (!WriteFile(hFile, data_ptr + offset, chunk, &written, NULL) || written != chunk) {
            *win32_err_out = (uint32_t)GetLastError();
            rc = BWN_ERR_FILE_IO;
            break;
        }
        offset += (size_t)written;
    }

    CloseHandle(hFile);
    free(wpath);
    return rc;
}

int32_t bwn_read_file_long(
    const uint8_t* path_ptr,
    size_t path_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len,
    uint32_t* win32_err_out
) {
    if (!out_len || !win32_err_out) return BWN_ERR_INVALID_ARG;
    *out_len = 0;
    *win32_err_out = 0;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 1);
    if (!wpath) return BWN_ERR_UTF16;

    HANDLE hFile = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        NULL
    );
    free(wpath);
    if (hFile == INVALID_HANDLE_VALUE) {
        *win32_err_out = (uint32_t)GetLastError();
        return BWN_ERR_FILE_IO;
    }

    size_t total = 0;
    int32_t rc = BWN_OK;
    for (;;) {
        if (total == out_cap) {
            uint8_t probe = 0;
            DWORD got = 0;
            if (!ReadFile(hFile, &probe, 1, &got, NULL)) {
                *win32_err_out = (uint32_t)GetLastError();
                rc = BWN_ERR_FILE_IO;
            } else if (got > 0) {
                rc = BWN_ERR_BUFFER_TOO_SMALL;
            }
            break;
        }
        size_t rem = out_cap - total;
        DWORD want = (DWORD)(rem > 65536 ? 65536 : rem);
        DWORD got = 0;
        if (!ReadFile(hFile, out_ptr + total, want, &got, NULL)) {
            *win32_err_out = (uint32_t)GetLastError();
            rc = BWN_ERR_FILE_IO;
            break;
        }
        if (got == 0) break;
        total += (size_t)got;
    }

    CloseHandle(hFile);
    if (rc == BWN_OK) *out_len = (uint64_t)total;
    return rc;
}

int32_t bwn_remove_file_long(const uint8_t* path_ptr, size_t path_len, uint32_t* win32_err_out) {
    if (!win32_err_out) return BWN_ERR_INVALID_ARG;
    *win32_err_out = 0;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 1);
    if (!wpath) return BWN_ERR_UTF16;

    BOOL ok = DeleteFileW(wpath);
    DWORD err = ok ? 0 : GetLastError();
    free(wpath);
    *win32_err_out = (uint32_t)err;
    return ok ? BWN_OK : BWN_ERR_FILE_IO;
}

int32_t bwn_remove_dir_long(const uint8_t* path_ptr, size_t path_len, uint32_t* win32_err_out) {
    if (!win32_err_out) return BWN_ERR_INVALID_ARG;
    *win32_err_out = 0;

    wchar_t* wpath = bwn_utf8_to_wide_path(path_ptr, path_len, 1);
    if (!wpath) return BWN_ERR_UTF16;

    BOOL ok = RemoveDirectoryW(wpath);
    DWORD err = ok ? 0 : GetLastError();
    free(wpath);
    *win32_err_out = (uint32_t)err;
    return ok ? BWN_OK : BWN_ERR_FILE_IO;
}

#else

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

int32_t bwn_is_windows(void) { return 0; }

int32_t bwn_host_platform(void) {
    struct utsname u;
    if (uname(&u) != 0) return 0;
    if (strcmp(u.sysname, "Darwin") == 0 && strcmp(u.machine, "arm64") == 0) return 4;
    if (strcmp(u.sysname, "Linux") == 0) {
        if (strcmp(u.machine, "x86_64") == 0) return 2;
        if (strcmp(u.machine, "aarch64") == 0 || strcmp(u.machine, "arm64") == 0) return 3;
    }
    return 0;
}

int32_t bwn_check_long_paths_enabled(void) { return -1; }

int32_t bwn_set_file_filetime(const uint8_t* p, size_t pl, uint64_t ft) {
    (void)p; (void)pl; (void)ft;
    return BWN_ERR_UNSUPPORTED;
}

static char* bwn_dup_cstr(const uint8_t* ptr, size_t len) {
    if (!ptr && len > 0) return NULL;
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] == 0) return NULL;
    }
    char* out = (char*)malloc(len + 1);
    if (!out) return NULL;
    if (len > 0) memcpy(out, ptr, len);
    out[len] = '\0';
    return out;
}

int32_t bwn_create_junction(const uint8_t* l, size_t ll, const uint8_t* t, size_t tl) {
    char* link = bwn_dup_cstr(l, ll);
    char* target = bwn_dup_cstr(t, tl);
    if (!link || !target) {
        free(link);
        free(target);
        return BWN_ERR_INVALID_ARG;
    }

    struct stat st;
    if (lstat(link, &st) == 0 && !S_ISLNK(st.st_mode)) {
        free(link);
        free(target);
        return BWN_ERR_REPARSE;
    }

    size_t tmp_cap = ll + 48;
    char* tmp_link = (char*)malloc(tmp_cap);
    if (!tmp_link) {
        free(link);
        free(target);
        return BWN_ERR_FILE_IO;
    }
    snprintf(tmp_link, tmp_cap, "%s.tmp.%ld", link, (long)getpid());
    unlink(tmp_link);

    int32_t rc = BWN_OK;
    if (symlink(target, tmp_link) != 0) {
        rc = BWN_ERR_REPARSE;
    } else if (rename(tmp_link, link) != 0) {
        unlink(tmp_link);
        rc = BWN_ERR_REPARSE;
    }

    free(tmp_link);
    free(link);
    free(target);
    return rc;
}

int32_t bwn_read_junction_target(const uint8_t* l, size_t ll, uint8_t* o, size_t oc, uint64_t* ol) {
    if (!ol) return BWN_ERR_INVALID_ARG;
    *ol = 0;
    char* link = bwn_dup_cstr(l, ll);
    if (!link) return BWN_ERR_INVALID_ARG;

    ssize_t n = readlink(link, (char*)o, oc);
    int saved_err = errno;
    free(link);
    if (n < 0) {
        if (saved_err == EINVAL || saved_err == ENOENT) return BWN_ERR_NOT_REPARSE;
        return BWN_ERR_REPARSE;
    }
    if ((size_t)n >= oc) return BWN_ERR_BUFFER_TOO_SMALL;
    *ol = (uint64_t)n;
    return BWN_OK;
}

int32_t bwn_open_lock(const uint8_t* p, size_t pl, uint32_t sm, uint64_t* ho, uint32_t* we) {
    (void)p; (void)pl; (void)sm;
    if (ho) *ho = 0;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_close_lock(uint64_t h) {
    (void)h;
    return BWN_OK;
}

int32_t bwn_try_delete(const uint8_t* p, size_t pl, uint32_t* we) {
    (void)p; (void)pl;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_try_rename(const uint8_t* f, size_t fl, const uint8_t* t, size_t tl, int32_t r, uint32_t* we) {
    (void)f; (void)fl; (void)t; (void)tl; (void)r;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_mkdir_long(const uint8_t* p, size_t pl, uint32_t* we) {
    (void)p; (void)pl;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_write_file_long(const uint8_t* p, size_t pl, const uint8_t* d, size_t dl, uint32_t* we) {
    (void)p; (void)pl; (void)d; (void)dl;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_read_file_long(const uint8_t* p, size_t pl, uint8_t* o, size_t oc, uint64_t* ol, uint32_t* we) {
    (void)p; (void)pl; (void)o; (void)oc;
    if (ol) *ol = 0;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_remove_file_long(const uint8_t* p, size_t pl, uint32_t* we) {
    (void)p; (void)pl;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

int32_t bwn_remove_dir_long(const uint8_t* p, size_t pl, uint32_t* we) {
    (void)p; (void)pl;
    if (we) *we = 0;
    return BWN_ERR_UNSUPPORTED;
}

#endif
