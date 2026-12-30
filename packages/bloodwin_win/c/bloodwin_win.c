#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * bloodwin_win.c
 * Thin, auditable, zero-third-party OS-native Windows shim for bloodwin.
 * Uses only built-in Windows SDK libraries: winhttp, bcrypt, advapi32, kernel32.
 * On non-Windows platforms, compiles cleanly as an unsupported-platform stub so
 * workspace check/test passes across Linux, macOS, and Windows CI.
 */

enum {
    BW_OK = 0,
    BW_ERR_INVALID_ARG = -1,
    BW_ERR_UTF16 = -2,
    BW_ERR_NON_HTTPS = -3,
    BW_ERR_BUFFER_TOO_SMALL = -4,
    BW_ERR_HTTP_OPEN = -5,
    BW_ERR_HTTP_CONNECT = -6,
    BW_ERR_HTTP_REQUEST = -7,
    BW_ERR_HTTP_STATUS = -8,
    BW_ERR_FILE_IO = -9,
    BW_ERR_CRYPTO = -10,
    BW_ERR_REPARSE = -11,
    BW_ERR_NOT_REPARSE = -12,
    BW_ERR_UNSUPPORTED = -100
};

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <stdlib.h>

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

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
} BW_MOUNT_POINT_REPARSE_BUFFER;

static wchar_t* bw_utf8_to_wide(const uint8_t* ptr, size_t len, int* out_chars) {
    if (!ptr && len > 0) return NULL;
    if (len == 0) {
        wchar_t* empty = (wchar_t*)calloc(1, sizeof(wchar_t));
        if (out_chars) *out_chars = 0;
        return empty;
    }
    if (len > (size_t)0x3fffffff) return NULL;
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

static int32_t bw_wide_to_utf8(const wchar_t* wptr, int wlen, uint8_t* out_ptr, size_t out_cap, uint64_t* out_len) {
    if (wlen <= 0) {
        if (out_len) *out_len = 0;
        return BW_OK;
    }
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wptr, wlen, NULL, 0, NULL, NULL);
    if (needed <= 0) return BW_ERR_UTF16;
    if ((size_t)needed > out_cap) return BW_ERR_BUFFER_TOO_SMALL;
    int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wptr, wlen, (char*)out_ptr, (int)out_cap, NULL, NULL);
    if (written <= 0) return BW_ERR_UTF16;
    if (out_len) *out_len = (uint64_t)written;
    return BW_OK;
}

int32_t bw_is_windows(void) {
    return 1;
}

/* 1=windows-x86_64, 2=linux-x86_64, 3=linux-arm64, 4=macos-arm64, 0=unknown */
int32_t bw_host_platform(void) {
    return 1;
}

static int32_t bw_open_https_request(
    const wchar_t* wurl,
    HINTERNET* out_session,
    HINTERNET* out_connect,
    HINTERNET* out_request,
    uint32_t* status_out
) {
    URL_COMPONENTS uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.dwSchemeLength = (DWORD)-1;
    uc.dwHostNameLength = (DWORD)-1;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;

    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) {
        return BW_ERR_INVALID_ARG;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) {
        return BW_ERR_NON_HTTPS;
    }

    wchar_t* host = (wchar_t*)calloc((size_t)uc.dwHostNameLength + 1, sizeof(wchar_t));
    size_t path_total = (size_t)uc.dwUrlPathLength + (size_t)uc.dwExtraInfoLength;
    wchar_t* path = (wchar_t*)calloc(path_total + 2, sizeof(wchar_t));
    if (!host || !path) {
        free(host);
        free(path);
        return BW_ERR_HTTP_OPEN;
    }
    memcpy(host, uc.lpszHostName, (size_t)uc.dwHostNameLength * sizeof(wchar_t));
    if (uc.dwUrlPathLength > 0) {
        memcpy(path, uc.lpszUrlPath, (size_t)uc.dwUrlPathLength * sizeof(wchar_t));
    } else {
        path[0] = L'/';
        uc.dwUrlPathLength = 1;
    }
    if (uc.dwExtraInfoLength > 0) {
        memcpy(path + uc.dwUrlPathLength, uc.lpszExtraInfo, (size_t)uc.dwExtraInfoLength * sizeof(wchar_t));
    }

    HINTERNET hSession = WinHttpOpen(
        L"bloodwin/0.1.0 (+https://github.com/bloodworksdev/bloodwin)",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!hSession) {
        hSession = WinHttpOpen(
            L"bloodwin/0.1.0 (+https://github.com/bloodworksdev/bloodwin)",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0
        );
    }
    if (!hSession) {
        free(host);
        free(path);
        return BW_ERR_HTTP_OPEN;
    }

    WinHttpSetTimeouts(hSession, 15000, 15000, 30000, 60000);
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    free(host);
    if (!hConnect) {
        free(path);
        WinHttpCloseHandle(hSession);
        return BW_ERR_HTTP_CONNECT;
    }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect,
        L"GET",
        path,
        NULL,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    );
    free(path);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return BW_ERR_HTTP_REQUEST;
    }

    const wchar_t* headers = L"Accept: application/vnd.github+json, text/plain, application/octet-stream, */*\r\n";
    if (!WinHttpSendRequest(hRequest, headers, (DWORD)-1L, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hRequest, NULL)) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return BW_ERR_HTTP_REQUEST;
    }

    DWORD status = 0;
    DWORD status_size = sizeof(status);
    if (!WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status,
            &status_size,
            WINHTTP_NO_HEADER_INDEX)) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return BW_ERR_HTTP_STATUS;
    }

    if (status_out) *status_out = (uint32_t)status;
    *out_session = hSession;
    *out_connect = hConnect;
    *out_request = hRequest;
    return BW_OK;
}

int32_t bw_http_get_text(
    const uint8_t* url_ptr,
    size_t url_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len,
    uint32_t* status_out
) {
    if (!out_len || !status_out) return BW_ERR_INVALID_ARG;
    *out_len = 0;
    *status_out = 0;

    wchar_t* wurl = bw_utf8_to_wide(url_ptr, url_len, NULL);
    if (!wurl) return BW_ERR_UTF16;

    HINTERNET hSession = NULL, hConnect = NULL, hRequest = NULL;
    int32_t rc = bw_open_https_request(wurl, &hSession, &hConnect, &hRequest, status_out);
    free(wurl);
    if (rc != BW_OK) return rc;

    size_t total = 0;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
            rc = BW_ERR_HTTP_REQUEST;
            break;
        }
        if (avail == 0) {
            rc = BW_OK;
            break;
        }
        if (total + (size_t)avail > out_cap) {
            rc = BW_ERR_BUFFER_TOO_SMALL;
            break;
        }
        DWORD read_now = 0;
        if (!WinHttpReadData(hRequest, out_ptr + total, avail, &read_now)) {
            rc = BW_ERR_HTTP_REQUEST;
            break;
        }
        if (read_now == 0) {
            rc = BW_OK;
            break;
        }
        total += (size_t)read_now;
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    *out_len = (uint64_t)total;
    return rc;
}

int32_t bw_http_download_file(
    const uint8_t* url_ptr,
    size_t url_len,
    const uint8_t* dest_ptr,
    size_t dest_len,
    uint32_t* status_out,
    uint64_t* bytes_written
) {
    if (!status_out || !bytes_written) return BW_ERR_INVALID_ARG;
    *status_out = 0;
    *bytes_written = 0;

    wchar_t* wurl = bw_utf8_to_wide(url_ptr, url_len, NULL);
    wchar_t* wdest = bw_utf8_to_wide(dest_ptr, dest_len, NULL);
    if (!wurl || !wdest) {
        free(wurl);
        free(wdest);
        return BW_ERR_UTF16;
    }

    HINTERNET hSession = NULL, hConnect = NULL, hRequest = NULL;
    int32_t rc = bw_open_https_request(wurl, &hSession, &hConnect, &hRequest, status_out);
    free(wurl);
    if (rc != BW_OK) {
        free(wdest);
        return rc;
    }

    if (*status_out < 200 || *status_out >= 300) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        free(wdest);
        return BW_ERR_HTTP_STATUS;
    }

    HANDLE hFile = CreateFileW(wdest, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        free(wdest);
        return BW_ERR_FILE_IO;
    }

    uint8_t* chunk = (uint8_t*)malloc(65536);
    if (!chunk) {
        CloseHandle(hFile);
        DeleteFileW(wdest);
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        free(wdest);
        return BW_ERR_FILE_IO;
    }

    uint64_t total = 0;
    for (;;) {
        DWORD read_now = 0;
        if (!WinHttpReadData(hRequest, chunk, 65536, &read_now)) {
            rc = BW_ERR_HTTP_REQUEST;
            break;
        }
        if (read_now == 0) {
            rc = BW_OK;
            break;
        }
        DWORD written = 0;
        if (!WriteFile(hFile, chunk, read_now, &written, NULL) || written != read_now) {
            rc = BW_ERR_FILE_IO;
            break;
        }
        total += (uint64_t)written;
    }

    free(chunk);
    CloseHandle(hFile);
    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (rc != BW_OK) {
        DeleteFileW(wdest);
    } else {
        *bytes_written = total;
    }
    free(wdest);
    return rc;
}

int32_t bw_sha256_file(
    const uint8_t* path_ptr,
    size_t path_len,
    uint8_t* out_hex_ptr,
    size_t out_hex_cap
) {
    if (!out_hex_ptr || out_hex_cap < 64) return BW_ERR_BUFFER_TOO_SMALL;

    wchar_t* wpath = bw_utf8_to_wide(path_ptr, path_len, NULL);
    if (!wpath) return BW_ERR_UTF16;

    HANDLE hFile = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    free(wpath);
    if (hFile == INVALID_HANDLE_VALUE) return BW_ERR_FILE_IO;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD obj_len = 0, cb_data = 0;
    uint8_t* hash_obj = NULL;
    uint8_t* chunk = NULL;
    int32_t rc = BW_ERR_CRYPTO;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) goto cleanup;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_data, 0) != 0) goto cleanup;

    hash_obj = (uint8_t*)malloc(obj_len);
    chunk = (uint8_t*)malloc(65536);
    if (!hash_obj || !chunk) goto cleanup;

    if (BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0) != 0) goto cleanup;

    for (;;) {
        DWORD read_now = 0;
        if (!ReadFile(hFile, chunk, 65536, &read_now, NULL)) {
            rc = BW_ERR_FILE_IO;
            goto cleanup;
        }
        if (read_now == 0) break;
        if (BCryptHashData(hHash, chunk, read_now, 0) != 0) {
            rc = BW_ERR_CRYPTO;
            goto cleanup;
        }
    }

    uint8_t digest[32];
    if (BCryptFinishHash(hHash, digest, 32, 0) != 0) goto cleanup;

    static const char hex_digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hex_ptr[i * 2]     = (uint8_t)hex_digits[(digest[i] >> 4) & 0xF];
        out_hex_ptr[i * 2 + 1] = (uint8_t)hex_digits[digest[i] & 0xF];
    }
    rc = BW_OK;

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    free(chunk);
    free(hash_obj);
    CloseHandle(hFile);
    return rc;
}

int32_t bw_set_file_filetime(
    const uint8_t* path_ptr,
    size_t path_len,
    uint64_t filetime_ticks
) {
    wchar_t* wpath = bw_utf8_to_wide(path_ptr, path_len, NULL);
    if (!wpath) return BW_ERR_UTF16;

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
    if (hFile == INVALID_HANDLE_VALUE) return BW_ERR_FILE_IO;

    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(filetime_ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(filetime_ticks >> 32);

    BOOL ok = SetFileTime(hFile, NULL, NULL, &ft);
    CloseHandle(hFile);
    return ok ? BW_OK : BW_ERR_FILE_IO;
}

int32_t bw_check_long_paths_enabled(void) {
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

int32_t bw_create_junction(
    const uint8_t* link_ptr,
    size_t link_len,
    const uint8_t* target_ptr,
    size_t target_len
) {
    wchar_t* wlink = bw_utf8_to_wide(link_ptr, link_len, NULL);
    wchar_t* wtarget = bw_utf8_to_wide(target_ptr, target_len, NULL);
    if (!wlink || !wtarget) {
        free(wlink);
        free(wtarget);
        return BW_ERR_UTF16;
    }

    wchar_t full_target[32768];
    DWORD full_len = GetFullPathNameW(wtarget, 32768, full_target, NULL);
    free(wtarget);
    if (full_len == 0 || full_len >= 32000) {
        free(wlink);
        return BW_ERR_INVALID_ARG;
    }

    DWORD attrs = GetFileAttributesW(wlink);
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (!RemoveDirectoryW(wlink)) {
                free(wlink);
                return BW_ERR_REPARSE;
            }
        } else {
            free(wlink);
            return BW_ERR_REPARSE;
        }
    }

    if (!CreateDirectoryW(wlink, NULL)) {
        free(wlink);
        return BW_ERR_FILE_IO;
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
        return BW_ERR_FILE_IO;
    }

    /* SubstituteName: "\??\" + full_target; PrintName: full_target */
    size_t sub_chars = 4 + (size_t)full_len;
    size_t print_chars = (size_t)full_len;
    size_t sub_bytes = sub_chars * sizeof(wchar_t);
    size_t print_bytes = print_chars * sizeof(wchar_t);
    size_t data_bytes = 8 + sub_bytes + sizeof(wchar_t) + print_bytes + sizeof(wchar_t);
    size_t total_bytes = 8 + data_bytes;

    BW_MOUNT_POINT_REPARSE_BUFFER* buf = (BW_MOUNT_POINT_REPARSE_BUFFER*)calloc(1, total_bytes);
    if (!buf) {
        CloseHandle(hDir);
        RemoveDirectoryW(wlink);
        free(wlink);
        return BW_ERR_REPARSE;
    }

    buf->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    buf->ReparseDataLength = (WORD)data_bytes;
    buf->Reserved = 0;
    buf->SubstituteNameOffset = 0;
    buf->SubstituteNameLength = (WORD)sub_bytes;
    buf->PrintNameOffset = (WORD)(sub_bytes + sizeof(wchar_t));
    buf->PrintNameLength = (WORD)print_bytes;

    memcpy(buf->PathBuffer, L"\\??\\", 4 * sizeof(wchar_t));
    memcpy(buf->PathBuffer + 4, full_target, (size_t)full_len * sizeof(wchar_t));
    buf->PathBuffer[sub_chars] = L'\0';
    memcpy(buf->PathBuffer + sub_chars + 1, full_target, (size_t)full_len * sizeof(wchar_t));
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
        return BW_ERR_REPARSE;
    }
    free(wlink);
    return BW_OK;
}

int32_t bw_read_junction_target(
    const uint8_t* link_ptr,
    size_t link_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len
) {
    if (!out_len) return BW_ERR_INVALID_ARG;
    *out_len = 0;

    wchar_t* wlink = bw_utf8_to_wide(link_ptr, link_len, NULL);
    if (!wlink) return BW_ERR_UTF16;

    DWORD attrs = GetFileAttributesW(wlink);
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        free(wlink);
        return BW_ERR_NOT_REPARSE;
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
    if (hDir == INVALID_HANDLE_VALUE) return BW_ERR_FILE_IO;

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
    if (!ok || returned < 16) return BW_ERR_REPARSE;

    const BW_MOUNT_POINT_REPARSE_BUFFER* buf = (const BW_MOUNT_POINT_REPARSE_BUFFER*)raw;
    if (buf->ReparseTag != IO_REPARSE_TAG_MOUNT_POINT) return BW_ERR_NOT_REPARSE;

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
        return BW_ERR_REPARSE;
    }

    return bw_wide_to_utf8(target_w, target_chars, out_ptr, out_cap, out_len);
}

#else

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

int32_t bw_is_windows(void) { return 0; }

int32_t bw_host_platform(void) {
    struct utsname u;
    if (uname(&u) != 0) return 0;
    if (strcmp(u.sysname, "Darwin") == 0 && strcmp(u.machine, "arm64") == 0) return 4;
    if (strcmp(u.sysname, "Linux") == 0) {
        if (strcmp(u.machine, "x86_64") == 0) return 2;
        if (strcmp(u.machine, "aarch64") == 0 || strcmp(u.machine, "arm64") == 0) return 3;
    }
    return 0;
}

int32_t bw_http_get_text(const uint8_t* u, size_t ul, uint8_t* o, size_t oc, uint64_t* ol, uint32_t* s) {
    (void)u; (void)ul; (void)o; (void)oc;
    if (ol) *ol = 0;
    if (s) *s = 0;
    return BW_ERR_UNSUPPORTED;
}

int32_t bw_http_download_file(const uint8_t* u, size_t ul, const uint8_t* d, size_t dl, uint32_t* s, uint64_t* bw) {
    (void)u; (void)ul; (void)d; (void)dl;
    if (s) *s = 0;
    if (bw) *bw = 0;
    return BW_ERR_UNSUPPORTED;
}

int32_t bw_sha256_file(const uint8_t* p, size_t pl, uint8_t* o, size_t oc) {
    (void)p; (void)pl; (void)o; (void)oc;
    return BW_ERR_UNSUPPORTED;
}

int32_t bw_set_file_filetime(const uint8_t* p, size_t pl, uint64_t ft) {
    (void)p; (void)pl; (void)ft;
    return BW_ERR_UNSUPPORTED;
}

int32_t bw_check_long_paths_enabled(void) { return -1; }

static char* bw_dup_cstr(const uint8_t* ptr, size_t len) {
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

/* POSIX equivalent of Windows NTFS junction: atomic symlink replace via temp link + rename(). */
int32_t bw_create_junction(const uint8_t* l, size_t ll, const uint8_t* t, size_t tl) {
    char* link = bw_dup_cstr(l, ll);
    char* target = bw_dup_cstr(t, tl);
    if (!link || !target) {
        free(link);
        free(target);
        return BW_ERR_INVALID_ARG;
    }

    struct stat st;
    if (lstat(link, &st) == 0 && !S_ISLNK(st.st_mode)) {
        free(link);
        free(target);
        return BW_ERR_REPARSE;
    }

    size_t tmp_cap = ll + 48;
    char* tmp_link = (char*)malloc(tmp_cap);
    if (!tmp_link) {
        free(link);
        free(target);
        return BW_ERR_FILE_IO;
    }
    snprintf(tmp_link, tmp_cap, "%s.tmp.%ld", link, (long)getpid());
    unlink(tmp_link);

    int32_t rc = BW_OK;
    if (symlink(target, tmp_link) != 0) {
        rc = BW_ERR_REPARSE;
    } else if (rename(tmp_link, link) != 0) {
        unlink(tmp_link);
        rc = BW_ERR_REPARSE;
    }

    free(tmp_link);
    free(link);
    free(target);
    return rc;
}

int32_t bw_read_junction_target(const uint8_t* l, size_t ll, uint8_t* o, size_t oc, uint64_t* ol) {
    if (!ol) return BW_ERR_INVALID_ARG;
    *ol = 0;
    char* link = bw_dup_cstr(l, ll);
    if (!link) return BW_ERR_INVALID_ARG;

    ssize_t n = readlink(link, (char*)o, oc);
    int saved_err = errno;
    free(link);
    if (n < 0) {
        if (saved_err == EINVAL || saved_err == ENOENT) return BW_ERR_NOT_REPARSE;
        return BW_ERR_REPARSE;
    }
    if ((size_t)n >= oc) return BW_ERR_BUFFER_TOO_SMALL;
    *ol = (uint64_t)n;
    return BW_OK;
}

#endif
