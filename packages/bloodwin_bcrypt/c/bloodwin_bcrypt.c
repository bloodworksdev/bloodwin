#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * bloodwin_bcrypt.c
 * Thin, auditable, zero-third-party Windows CNG (BCrypt) shim.
 * Uses only built-in Windows SDK libraries: bcrypt, kernel32.
 * Compiles cleanly as an unsupported-platform stub on POSIX hosts.
 */

enum {
    BWB_OK = 0,
    BWB_ERR_INVALID_ARG = -1,
    BWB_ERR_UTF16 = -2,
    BWB_ERR_BUFFER_TOO_SMALL = -3,
    BWB_ERR_FILE_IO = -4,
    BWB_ERR_CRYPTO = -5,
    BWB_ERR_UNSUPPORTED = -100
};

enum {
    BWB_ALG_SHA256 = 1,
    BWB_ALG_SHA512 = 2
};

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <stdlib.h>

static int bwb_has_embedded_nul(const uint8_t* ptr, size_t len) {
    if (!ptr && len > 0) return 1;
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] == 0) return 1;
    }
    return 0;
}

/* Converts a UTF-8 path to UTF-16 and adds a verbatim \\?\ prefix for long paths (>= 240 chars). */
static wchar_t* bwb_utf8_path_to_wide(const uint8_t* ptr, size_t len) {
    if (!ptr || len == 0 || len > (size_t)0x3fffffff) return NULL;
    if (bwb_has_embedded_nul(ptr, len)) return NULL;

    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char*)ptr, (int)len, NULL, 0);
    if (needed <= 0) return NULL;

    wchar_t* raw = (wchar_t*)calloc((size_t)needed + 1, sizeof(wchar_t));
    if (!raw) return NULL;
    int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char*)ptr, (int)len, raw, needed);
    if (written <= 0) {
        free(raw);
        return NULL;
    }
    raw[written] = L'\0';

    /* Already verbatim or device prefixed: keep untouched. */
    if (written >= 4 && raw[0] == L'\\' && raw[1] == L'\\' && (raw[2] == L'?' || raw[2] == L'.') && raw[3] == L'\\') {
        return raw;
    }

    if (written < 240) {
        return raw;
    }

    /* Normalize forward slashes for verbatim Win32 paths. */
    for (int i = 0; i < written; ++i) {
        if (raw[i] == L'/') raw[i] = L'\\';
    }

    /* UNC path \\server\share -> \\?\UNC\server\share */
    if (written >= 2 && raw[0] == L'\\' && raw[1] == L'\\') {
        size_t total = (size_t)written + 6;
        wchar_t* ext = (wchar_t*)calloc(total + 1, sizeof(wchar_t));
        if (!ext) {
            free(raw);
            return NULL;
        }
        memcpy(ext, L"\\\\?\\UNC\\", 8 * sizeof(wchar_t));
        memcpy(ext + 8, raw + 2, (size_t)(written - 2) * sizeof(wchar_t));
        ext[total] = L'\0';
        free(raw);
        return ext;
    }

    /* Drive-absolute path C:\... -> \\?\C:\... */
    if (written >= 3 && raw[1] == L':' && raw[2] == L'\\') {
        size_t total = (size_t)written + 4;
        wchar_t* ext = (wchar_t*)calloc(total + 1, sizeof(wchar_t));
        if (!ext) {
            free(raw);
            return NULL;
        }
        memcpy(ext, L"\\\\?\\", 4 * sizeof(wchar_t));
        memcpy(ext + 4, raw, (size_t)written * sizeof(wchar_t));
        ext[total] = L'\0';
        free(raw);
        return ext;
    }

    return raw;
}

static LPCWSTR bwb_alg_name(int32_t alg_id, DWORD* expected_digest_len) {
    if (alg_id == BWB_ALG_SHA256) {
        if (expected_digest_len) *expected_digest_len = 32;
        return BCRYPT_SHA256_ALGORITHM;
    }
    if (alg_id == BWB_ALG_SHA512) {
        if (expected_digest_len) *expected_digest_len = 64;
        return BCRYPT_SHA512_ALGORITHM;
    }
    return NULL;
}

static int32_t bwb_hash_feed(BCRYPT_HASH_HANDLE hHash, const uint8_t* ptr, size_t len) {
    const size_t max_chunk = (size_t)1 << 28;
    size_t offset = 0;
    while (offset < len) {
        size_t rem = len - offset;
        ULONG chunk = (ULONG)(rem > max_chunk ? max_chunk : rem);
        if (BCryptHashData(hHash, (PUCHAR)(ptr + offset), chunk, 0) != 0) {
            return BWB_ERR_CRYPTO;
        }
        offset += (size_t)chunk;
    }
    return BWB_OK;
}

int32_t bwb_is_supported(void) {
    return 1;
}

int32_t bwb_hash_bytes(
    int32_t alg_id,
    const uint8_t* data_ptr,
    size_t data_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len
) {
    if (!out_len) return BWB_ERR_INVALID_ARG;
    *out_len = 0;
    if (!data_ptr && data_len > 0) return BWB_ERR_INVALID_ARG;

    DWORD digest_len = 0;
    LPCWSTR alg = bwb_alg_name(alg_id, &digest_len);
    if (!alg) return BWB_ERR_INVALID_ARG;
    if (!out_ptr || out_cap < (size_t)digest_len) return BWB_ERR_BUFFER_TOO_SMALL;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD obj_len = 0, cb_data = 0;
    uint8_t* hash_obj = NULL;
    int32_t rc = BWB_ERR_CRYPTO;

    if (BCryptOpenAlgorithmProvider(&hAlg, alg, NULL, 0) != 0) goto cleanup;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_data, 0) != 0) goto cleanup;

    hash_obj = (uint8_t*)malloc(obj_len);
    if (!hash_obj) goto cleanup;

    if (BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0) != 0) goto cleanup;
    if (data_len > 0) {
        rc = bwb_hash_feed(hHash, data_ptr, data_len);
        if (rc != BWB_OK) goto cleanup;
    }
    if (BCryptFinishHash(hHash, out_ptr, digest_len, 0) != 0) {
        rc = BWB_ERR_CRYPTO;
        goto cleanup;
    }

    *out_len = (uint64_t)digest_len;
    rc = BWB_OK;

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    if (hash_obj) {
        SecureZeroMemory(hash_obj, obj_len);
        free(hash_obj);
    }
    return rc;
}

int32_t bwb_hmac_bytes(
    int32_t alg_id,
    const uint8_t* key_ptr,
    size_t key_len,
    const uint8_t* data_ptr,
    size_t data_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len
) {
    if (!out_len) return BWB_ERR_INVALID_ARG;
    *out_len = 0;
    if ((!key_ptr && key_len > 0) || (!data_ptr && data_len > 0)) return BWB_ERR_INVALID_ARG;
    if (key_len > (size_t)0x7fffffff) return BWB_ERR_INVALID_ARG;

    DWORD digest_len = 0;
    LPCWSTR alg = bwb_alg_name(alg_id, &digest_len);
    if (!alg) return BWB_ERR_INVALID_ARG;
    if (!out_ptr || out_cap < (size_t)digest_len) return BWB_ERR_BUFFER_TOO_SMALL;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD obj_len = 0, cb_data = 0;
    uint8_t* hash_obj = NULL;
    uint8_t empty_key_dummy = 0;
    PUCHAR secret_ptr = key_len > 0 ? (PUCHAR)key_ptr : &empty_key_dummy;
    int32_t rc = BWB_ERR_CRYPTO;

    if (BCryptOpenAlgorithmProvider(&hAlg, alg, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) goto cleanup;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_data, 0) != 0) goto cleanup;

    hash_obj = (uint8_t*)malloc(obj_len);
    if (!hash_obj) goto cleanup;

    if (BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, secret_ptr, (ULONG)key_len, 0) != 0) goto cleanup;
    if (data_len > 0) {
        rc = bwb_hash_feed(hHash, data_ptr, data_len);
        if (rc != BWB_OK) goto cleanup;
    }
    if (BCryptFinishHash(hHash, out_ptr, digest_len, 0) != 0) {
        rc = BWB_ERR_CRYPTO;
        goto cleanup;
    }

    *out_len = (uint64_t)digest_len;
    rc = BWB_OK;

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    if (hash_obj) {
        SecureZeroMemory(hash_obj, obj_len);
        free(hash_obj);
    }
    return rc;
}

int32_t bwb_hash_file(
    int32_t alg_id,
    const uint8_t* path_ptr,
    size_t path_len,
    uint8_t* out_ptr,
    size_t out_cap,
    uint64_t* out_len
) {
    if (!out_len) return BWB_ERR_INVALID_ARG;
    *out_len = 0;

    DWORD digest_len = 0;
    LPCWSTR alg = bwb_alg_name(alg_id, &digest_len);
    if (!alg) return BWB_ERR_INVALID_ARG;
    if (!out_ptr || out_cap < (size_t)digest_len) return BWB_ERR_BUFFER_TOO_SMALL;

    wchar_t* wpath = bwb_utf8_path_to_wide(path_ptr, path_len);
    if (!wpath) return BWB_ERR_UTF16;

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
    if (hFile == INVALID_HANDLE_VALUE) return BWB_ERR_FILE_IO;

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD obj_len = 0, cb_data = 0;
    uint8_t* hash_obj = NULL;
    uint8_t* chunk = NULL;
    int32_t rc = BWB_ERR_CRYPTO;

    if (BCryptOpenAlgorithmProvider(&hAlg, alg, NULL, 0) != 0) goto cleanup;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_data, 0) != 0) goto cleanup;

    hash_obj = (uint8_t*)malloc(obj_len);
    chunk = (uint8_t*)malloc(65536);
    if (!hash_obj || !chunk) goto cleanup;

    if (BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0) != 0) goto cleanup;

    for (;;) {
        DWORD read_now = 0;
        if (!ReadFile(hFile, chunk, 65536, &read_now, NULL)) {
            rc = BWB_ERR_FILE_IO;
            goto cleanup;
        }
        if (read_now == 0) break;
        if (BCryptHashData(hHash, chunk, read_now, 0) != 0) {
            rc = BWB_ERR_CRYPTO;
            goto cleanup;
        }
    }

    if (BCryptFinishHash(hHash, out_ptr, digest_len, 0) != 0) {
        rc = BWB_ERR_CRYPTO;
        goto cleanup;
    }

    *out_len = (uint64_t)digest_len;
    rc = BWB_OK;

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    free(chunk);
    if (hash_obj) {
        SecureZeroMemory(hash_obj, obj_len);
        free(hash_obj);
    }
    CloseHandle(hFile);
    return rc;
}

int32_t bwb_random_bytes(uint8_t* out_ptr, size_t out_len) {
    if (out_len == 0) return BWB_OK;
    if (!out_ptr) return BWB_ERR_INVALID_ARG;

    const size_t max_chunk = (size_t)1 << 28;
    size_t offset = 0;
    while (offset < out_len) {
        size_t rem = out_len - offset;
        ULONG chunk = (ULONG)(rem > max_chunk ? max_chunk : rem);
        if (BCryptGenRandom(NULL, (PUCHAR)(out_ptr + offset), chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return BWB_ERR_CRYPTO;
        }
        offset += (size_t)chunk;
    }
    return BWB_OK;
}

#else

int32_t bwb_is_supported(void) { return 0; }

int32_t bwb_hash_bytes(int32_t alg_id, const uint8_t* d, size_t dl, uint8_t* o, size_t oc, uint64_t* ol) {
    (void)alg_id; (void)d; (void)dl; (void)o; (void)oc;
    if (ol) *ol = 0;
    return BWB_ERR_UNSUPPORTED;
}

int32_t bwb_hmac_bytes(
    int32_t alg_id,
    const uint8_t* k, size_t kl,
    const uint8_t* d, size_t dl,
    uint8_t* o, size_t oc, uint64_t* ol
) {
    (void)alg_id; (void)k; (void)kl; (void)d; (void)dl; (void)o; (void)oc;
    if (ol) *ol = 0;
    return BWB_ERR_UNSUPPORTED;
}

int32_t bwb_hash_file(int32_t alg_id, const uint8_t* p, size_t pl, uint8_t* o, size_t oc, uint64_t* ol) {
    (void)alg_id; (void)p; (void)pl; (void)o; (void)oc;
    if (ol) *ol = 0;
    return BWB_ERR_UNSUPPORTED;
}

int32_t bwb_random_bytes(uint8_t* o, size_t ol) {
    (void)o; (void)ol;
    return BWB_ERR_UNSUPPORTED;
}

#endif
