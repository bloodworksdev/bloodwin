#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * bloodwin_http.c
 * Thin, auditable, zero-third-party OS-native Windows WinHTTP streaming shim.
 * Uses only built-in Windows SDK libraries: winhttp, kernel32.
 * Zero filesystem I/O inside C (caps: [.Net] only); file downloads stream in Blood via std.sys.Fs.
 * Enforces HTTPS-only requests, Windows system root certificates, automatic system proxy,
 * and disallows HTTPS -> HTTP redirect downgrades.
 */

enum {
    BWH_OK = 0,
    BWH_ERR_INVALID_ARG = -1,
    BWH_ERR_UTF16 = -2,
    BWH_ERR_NON_HTTPS = -3,
    BWH_ERR_BUFFER_TOO_SMALL = -4,
    BWH_ERR_HTTP_OPEN = -5,
    BWH_ERR_HTTP_CONNECT = -6,
    BWH_ERR_HTTP_REQUEST = -7,
    BWH_ERR_HTTP_STATUS = -8,
    BWH_ERR_UNSUPPORTED = -100
};

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>
#include <stdlib.h>

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

typedef struct {
    HINTERNET hSession;
    HINTERNET hConnect;
    HINTERNET hRequest;
} BWH_STREAM;

static int bwh_has_nul(const uint8_t* ptr, size_t len) {
    if (!ptr && len > 0) return 1;
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] == 0) return 1;
    }
    return 0;
}

static wchar_t* bwh_utf8_to_wide(const uint8_t* ptr, size_t len) {
    if (!ptr && len > 0) return NULL;
    if (bwh_has_nul(ptr, len)) return NULL;
    if (len == 0) {
        return (wchar_t*)calloc(1, sizeof(wchar_t));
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
    return buf;
}

static void bwh_query_header_utf8(
    HINTERNET hRequest,
    DWORD query_flag,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len
) {
    if (!out_len) return;
    *out_len = 0;
    if (!out_ptr || out_cap == 0) return;

    DWORD byte_len = 0;
    WinHttpQueryHeaders(
        hRequest,
        query_flag,
        WINHTTP_HEADER_NAME_BY_INDEX,
        WINHTTP_NO_OUTPUT_BUFFER,
        &byte_len,
        WINHTTP_NO_HEADER_INDEX
    );
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || byte_len == 0 || byte_len > 16384) {
        return;
    }

    wchar_t* wbuf = (wchar_t*)calloc((size_t)byte_len / sizeof(wchar_t) + 2, sizeof(wchar_t));
    if (!wbuf) return;
    if (!WinHttpQueryHeaders(
            hRequest,
            query_flag,
            WINHTTP_HEADER_NAME_BY_INDEX,
            wbuf,
            &byte_len,
            WINHTTP_NO_HEADER_INDEX)) {
        free(wbuf);
        return;
    }

    int wchars = (int)(byte_len / sizeof(wchar_t));
    while (wchars > 0 && wbuf[wchars - 1] == L'\0') {
        --wchars;
    }
    if (wchars > 0) {
        int needed = WideCharToMultiByte(CP_UTF8, 0, wbuf, wchars, NULL, 0, NULL, NULL);
        if (needed > 0 && (size_t)needed <= out_cap) {
            int written = WideCharToMultiByte(CP_UTF8, 0, wbuf, wchars, (char*)out_ptr, (int)out_cap, NULL, NULL);
            if (written > 0) {
                *out_len = (uint64_t)written;
            }
        }
    }
    free(wbuf);
}

static void bwh_query_content_length(HINTERNET hRequest, uint64_t* out_len, uint8_t* out_present) {
    if (out_len) *out_len = 0;
    if (out_present) *out_present = 0;

    wchar_t wbuf[64];
    DWORD byte_len = sizeof(wbuf);
    if (!WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_CONTENT_LENGTH,
            WINHTTP_HEADER_NAME_BY_INDEX,
            wbuf,
            &byte_len,
            WINHTTP_NO_HEADER_INDEX)) {
        return;
    }
    int wchars = (int)(byte_len / sizeof(wchar_t));
    uint64_t acc = 0;
    int saw_digit = 0;
    for (int i = 0; i < wchars; ++i) {
        wchar_t c = wbuf[i];
        if (c == L'\0') break;
        if (c >= L'0' && c <= L'9') {
            uint64_t d = (uint64_t)(c - L'0');
            if (acc > (UINT64_MAX - d) / 10ULL) return;
            acc = acc * 10ULL + d;
            saw_digit = 1;
        } else if (c != L' ' && c != L'\t') {
            return;
        }
    }
    if (saw_digit) {
        if (out_len) *out_len = acc;
        if (out_present) *out_present = 1;
    }
}

int32_t bwh_is_supported(void) {
    return 1;
}

int32_t bwh_open(
    const uint8_t* method_ptr,
    size_t method_len,
    const uint8_t* url_ptr,
    size_t url_len,
    const uint8_t* ua_ptr,
    size_t ua_len,
    const uint8_t* headers_ptr,
    size_t headers_len,
    const uint8_t* body_ptr,
    size_t body_len,
    uint32_t resolve_ms,
    uint32_t connect_ms,
    uint32_t send_ms,
    uint32_t recv_ms,
    uint32_t* status_out,
    uint8_t* ct_out,
    size_t ct_cap,
    uint64_t* ct_len_out,
    uint8_t* etag_out,
    size_t etag_cap,
    uint64_t* etag_len_out,
    uint64_t* content_length_out,
    uint8_t* has_content_length_out,
    uint64_t* handle_out
) {
    if (!status_out || !ct_len_out || !etag_len_out || !content_length_out || !has_content_length_out || !handle_out) {
        return BWH_ERR_INVALID_ARG;
    }
    *status_out = 0;
    *ct_len_out = 0;
    *etag_len_out = 0;
    *content_length_out = 0;
    *has_content_length_out = 0;
    *handle_out = 0;

    if (!method_ptr || method_len == 0 || method_len > 16) return BWH_ERR_INVALID_ARG;
    if (!url_ptr || url_len == 0) return BWH_ERR_INVALID_ARG;
    if (!body_ptr && body_len > 0) return BWH_ERR_INVALID_ARG;
    if (body_len > (size_t)0x7fffffff) return BWH_ERR_INVALID_ARG;

    wchar_t* wmethod = bwh_utf8_to_wide(method_ptr, method_len);
    wchar_t* wurl = bwh_utf8_to_wide(url_ptr, url_len);
    wchar_t* wua = (ua_ptr && ua_len > 0) ? bwh_utf8_to_wide(ua_ptr, ua_len) : NULL;
    wchar_t* wheaders = (headers_ptr && headers_len > 0) ? bwh_utf8_to_wide(headers_ptr, headers_len) : NULL;

    if (!wmethod || !wurl || ((ua_ptr && ua_len > 0) && !wua) || ((headers_ptr && headers_len > 0) && !wheaders)) {
        free(wmethod);
        free(wurl);
        free(wua);
        free(wheaders);
        return BWH_ERR_UTF16;
    }

    URL_COMPONENTS uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.dwSchemeLength = (DWORD)-1;
    uc.dwHostNameLength = (DWORD)-1;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;

    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) {
        free(wmethod);
        free(wurl);
        free(wua);
        free(wheaders);
        return BWH_ERR_INVALID_ARG;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS) {
        free(wmethod);
        free(wurl);
        free(wua);
        free(wheaders);
        return BWH_ERR_NON_HTTPS;
    }

    wchar_t* host = (wchar_t*)calloc((size_t)uc.dwHostNameLength + 1, sizeof(wchar_t));
    size_t path_total = (size_t)uc.dwUrlPathLength + (size_t)uc.dwExtraInfoLength;
    wchar_t* path = (wchar_t*)calloc(path_total + 2, sizeof(wchar_t));
    if (!host || !path) {
        free(host);
        free(path);
        free(wmethod);
        free(wurl);
        free(wua);
        free(wheaders);
        return BWH_ERR_HTTP_OPEN;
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
    free(wurl);

    const wchar_t* effective_ua = wua ? wua : L"bloodwin_http/0.2.0 (+https://github.com/bloodworksdev/bloodwin)";
    HINTERNET hSession = WinHttpOpen(
        effective_ua,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!hSession) {
        hSession = WinHttpOpen(
            effective_ua,
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0
        );
    }
    free(wua);
    if (!hSession) {
        free(host);
        free(path);
        free(wmethod);
        free(wheaders);
        return BWH_ERR_HTTP_OPEN;
    }

    int t_resolve = resolve_ms > 0 ? (int)resolve_ms : 15000;
    int t_connect = connect_ms > 0 ? (int)connect_ms : 15000;
    int t_send = send_ms > 0 ? (int)send_ms : 30000;
    int t_recv = recv_ms > 0 ? (int)recv_ms : 60000;
    WinHttpSetTimeouts(hSession, t_resolve, t_connect, t_send, t_recv);

    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    free(host);
    if (!hConnect) {
        free(path);
        free(wmethod);
        free(wheaders);
        WinHttpCloseHandle(hSession);
        return BWH_ERR_HTTP_CONNECT;
    }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect,
        wmethod,
        path,
        NULL,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    );
    free(path);
    free(wmethod);
    if (!hRequest) {
        free(wheaders);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return BWH_ERR_HTTP_REQUEST;
    }

    LPCWSTR hdr_ptr = wheaders ? wheaders : WINHTTP_NO_ADDITIONAL_HEADERS;
    DWORD hdr_len = wheaders ? (DWORD)-1L : 0;
    LPVOID opt_body = (body_ptr && body_len > 0) ? (LPVOID)body_ptr : WINHTTP_NO_REQUEST_DATA;
    DWORD opt_len = (DWORD)body_len;

    BOOL sent = WinHttpSendRequest(hRequest, hdr_ptr, hdr_len, opt_body, opt_len, opt_len, 0);
    free(wheaders);
    if (!sent || !WinHttpReceiveResponse(hRequest, NULL)) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return BWH_ERR_HTTP_REQUEST;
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
        return BWH_ERR_HTTP_STATUS;
    }

    *status_out = (uint32_t)status;
    bwh_query_header_utf8(hRequest, WINHTTP_QUERY_CONTENT_TYPE, ct_out, ct_cap, ct_len_out);
    bwh_query_header_utf8(hRequest, WINHTTP_QUERY_ETAG, etag_out, etag_cap, etag_len_out);
    bwh_query_content_length(hRequest, content_length_out, has_content_length_out);

    BWH_STREAM* stream = (BWH_STREAM*)malloc(sizeof(BWH_STREAM));
    if (!stream) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return BWH_ERR_HTTP_OPEN;
    }
    stream->hSession = hSession;
    stream->hConnect = hConnect;
    stream->hRequest = hRequest;
    *handle_out = (uint64_t)(uintptr_t)stream;
    return BWH_OK;
}

int32_t bwh_read(
    uint64_t handle,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* bytes_read_out
) {
    if (!bytes_read_out) return BWH_ERR_INVALID_ARG;
    *bytes_read_out = 0;
    if (handle == 0 || !out_ptr || out_cap == 0) return BWH_ERR_INVALID_ARG;

    BWH_STREAM* stream = (BWH_STREAM*)(uintptr_t)handle;
    DWORD want = (DWORD)(out_cap > 65536 ? 65536 : out_cap);
    DWORD got = 0;
    if (!WinHttpReadData(stream->hRequest, out_ptr, want, &got)) {
        return BWH_ERR_HTTP_REQUEST;
    }
    *bytes_read_out = (uint64_t)got;
    return BWH_OK;
}

int32_t bwh_close(uint64_t handle) {
    if (handle == 0) return BWH_OK;
    BWH_STREAM* stream = (BWH_STREAM*)(uintptr_t)handle;
    if (stream->hRequest) WinHttpCloseHandle(stream->hRequest);
    if (stream->hConnect) WinHttpCloseHandle(stream->hConnect);
    if (stream->hSession) WinHttpCloseHandle(stream->hSession);
    free(stream);
    return BWH_OK;
}

#else

int32_t bwh_is_supported(void) { return 0; }

int32_t bwh_open(
    const uint8_t* m, size_t ml,
    const uint8_t* u, size_t ul,
    const uint8_t* ua, size_t ual,
    const uint8_t* h, size_t hl,
    const uint8_t* b, size_t bl,
    uint32_t r_ms, uint32_t c_ms, uint32_t s_ms, uint32_t rv_ms,
    uint32_t* status_out,
    uint8_t* ct_out, size_t ct_cap, uint64_t* ct_len_out,
    uint8_t* etag_out, size_t etag_cap, uint64_t* etag_len_out,
    uint64_t* content_length_out, uint8_t* has_content_length_out,
    uint64_t* handle_out
) {
    (void)m; (void)ml; (void)u; (void)ul; (void)ua; (void)ual;
    (void)h; (void)hl; (void)b; (void)bl;
    (void)r_ms; (void)c_ms; (void)s_ms; (void)rv_ms;
    (void)ct_out; (void)ct_cap; (void)etag_out; (void)etag_cap;
    if (status_out) *status_out = 0;
    if (ct_len_out) *ct_len_out = 0;
    if (etag_len_out) *etag_len_out = 0;
    if (content_length_out) *content_length_out = 0;
    if (has_content_length_out) *has_content_length_out = 0;
    if (handle_out) *handle_out = 0;
    return BWH_ERR_UNSUPPORTED;
}

int32_t bwh_read(uint64_t h, uint8_t* o, size_t oc, uint64_t* br) {
    (void)h; (void)o; (void)oc;
    if (br) *br = 0;
    return BWH_ERR_UNSUPPORTED;
}

int32_t bwh_close(uint64_t h) {
    (void)h;
    return BWH_OK;
}

#endif
