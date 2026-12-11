#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error "mock_pkcs11_module.c requires ISO C23"
#endif

#include "ugarit/framework/pkcs11_min.h"

#include <string.h>

#ifdef _WIN32
#define MOCK_EXPORT __declspec(dllexport)
#else
#define MOCK_EXPORT __attribute__((visibility("default")))
#endif

static bool g_initialized = false;
static bool g_logged_in = false;
static CK_SLOT_ID g_active_slot = 0;
static uint8_t g_tmp_key[64];
static size_t g_tmp_key_len = 0;
static uint8_t g_unwrapped_key[64];
static size_t g_unwrapped_len = 0;
static CK_OBJECT_HANDLE g_find_matches[4];
static CK_ULONG g_find_count = 0;
static CK_ULONG g_find_cursor = 0;

static const uint8_t MOCK_KEK[32] = {
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18,
    0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
};

struct MockObj {
    CK_OBJECT_HANDLE handle;
    const char *label;
    uint8_t id[2];
    size_t id_len;
};

static const struct MockObj MOCK_OBJECTS[] = {
    {100, "ugarit-kek", {0x01, 0x02}, 2},
    {101, "dup-kek", {0x03, 0x00}, 1},
    {102, "dup-kek", {0x04, 0x00}, 1},
};

static CK_RV mock_C_Initialize(CK_VOID_PTR pInitArgs) {
    (void)pInitArgs;
    g_initialized = true;
    g_logged_in = false;
    g_active_slot = 0;
    return CKR_OK;
}

static CK_RV mock_C_Finalize(CK_VOID_PTR pReserved) {
    (void)pReserved;
    g_initialized = false;
    g_logged_in = false;
    return CKR_OK;
}

static CK_RV mock_C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount) {
    (void)tokenPresent;
    if (!pulCount) return CKR_FUNCTION_FAILED;
    if (pSlotList == NULL) {
        *pulCount = 2;
        return CKR_OK;
    }
    if (*pulCount < 2) return CKR_BUFFER_TOO_SMALL;
    pSlotList[0] = 1;
    pSlotList[1] = 2;
    *pulCount = 2;
    return CKR_OK;
}

static CK_RV mock_C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo) {
    if (!pInfo) return CKR_FUNCTION_FAILED;
    memset(pInfo, 0, sizeof(*pInfo));
    memset(pInfo->label, ' ', sizeof(pInfo->label));
    if (slotID == 1) {
        memcpy(pInfo->label, "ugarit-hsm", 10);
        return CKR_OK;
    }
    if (slotID == 2) {
        memcpy(pInfo->label, "other-token", 11);
        return CKR_OK;
    }
    return CKR_FUNCTION_FAILED;
}

static CK_RV mock_C_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR pApp, CK_VOID_PTR Notify, CK_SESSION_HANDLE_PTR phSession) {
    (void)flags;
    (void)pApp;
    (void)Notify;
    if (!g_initialized || (slotID != 1 && slotID != 2) || !phSession) return CKR_FUNCTION_FAILED;
    g_active_slot = slotID;
    *phSession = 42;
    return CKR_OK;
}

static CK_RV mock_C_CloseSession(CK_SESSION_HANDLE hSession) {
    (void)hSession;
    g_logged_in = false;
    g_active_slot = 0;
    return CKR_OK;
}

static CK_RV mock_C_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen) {
    (void)hSession;
    (void)userType;
    if (!pPin || ulPinLen != 6 || memcmp(pPin, "123456", 6) != 0) {
        return CKR_PIN_INCORRECT;
    }
    g_logged_in = true;
    return CKR_OK;
}

static CK_RV mock_C_CreateObject(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount, CK_OBJECT_HANDLE_PTR phObject) {
    (void)hSession;
    if (!g_logged_in || !phObject) return CKR_FUNCTION_FAILED;
    for (CK_ULONG i = 0; i < ulCount; ++i) {
        if (pTemplate[i].type == CKA_VALUE && pTemplate[i].ulValueLen <= sizeof(g_tmp_key)) {
            g_tmp_key_len = (size_t)pTemplate[i].ulValueLen;
            memcpy(g_tmp_key, pTemplate[i].pValue, g_tmp_key_len);
            *phObject = 200;
            return CKR_OK;
        }
    }
    return CKR_FUNCTION_FAILED;
}

static CK_RV mock_C_DestroyObject(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject) {
    (void)hSession;
    if (hObject == 200) g_tmp_key_len = 0;
    if (hObject == 300) g_unwrapped_len = 0;
    return CKR_OK;
}

static CK_RV mock_C_GetAttributeValue(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE hObject, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount) {
    (void)hSession;
    if (hObject != 300 || !pTemplate || ulCount == 0) return CKR_KEY_HANDLE_INVALID;
    for (CK_ULONG i = 0; i < ulCount; ++i) {
        if (pTemplate[i].type == CKA_VALUE) {
            if (pTemplate[i].pValue == NULL) {
                pTemplate[i].ulValueLen = (CK_ULONG)g_unwrapped_len;
            } else {
                if (pTemplate[i].ulValueLen < (CK_ULONG)g_unwrapped_len) return CKR_BUFFER_TOO_SMALL;
                memcpy(pTemplate[i].pValue, g_unwrapped_key, g_unwrapped_len);
            }
        }
    }
    return CKR_OK;
}

static CK_RV mock_C_FindObjectsInit(CK_SESSION_HANDLE hSession, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulCount) {
    (void)hSession;
    g_find_cursor = 0;
    g_find_count = 0;
    if (!g_logged_in || g_active_slot != 1) {
        return g_logged_in ? CKR_OK : CKR_FUNCTION_FAILED;
    }

    const char *want_label = NULL;
    size_t want_label_len = 0;
    const uint8_t *want_id = NULL;
    size_t want_id_len = 0;

    for (CK_ULONG i = 0; i < ulCount; ++i) {
        if (pTemplate[i].type == CKA_LABEL) {
            want_label = (const char *)pTemplate[i].pValue;
            want_label_len = (size_t)pTemplate[i].ulValueLen;
        } else if (pTemplate[i].type == CKA_ID) {
            want_id = (const uint8_t *)pTemplate[i].pValue;
            want_id_len = (size_t)pTemplate[i].ulValueLen;
        }
    }

    for (size_t idx = 0; idx < sizeof(MOCK_OBJECTS) / sizeof(MOCK_OBJECTS[0]); ++idx) {
        const struct MockObj *obj = &MOCK_OBJECTS[idx];
        if (want_label != NULL) {
            if (strlen(obj->label) != want_label_len || memcmp(obj->label, want_label, want_label_len) != 0) {
                continue;
            }
        }
        if (want_id != NULL) {
            if (obj->id_len != want_id_len || memcmp(obj->id, want_id, want_id_len) != 0) {
                continue;
            }
        }
        if (g_find_count < 4) {
            g_find_matches[g_find_count++] = obj->handle;
        }
    }
    return CKR_OK;
}

static CK_RV mock_C_FindObjects(CK_SESSION_HANDLE hSession, CK_OBJECT_HANDLE_PTR phObject, CK_ULONG ulMaxObjectCount, CK_ULONG_PTR pulObjectCount) {
    (void)hSession;
    if (!phObject || !pulObjectCount) return CKR_FUNCTION_FAILED;
    CK_ULONG out_n = 0;
    while (g_find_cursor < g_find_count && out_n < ulMaxObjectCount) {
        phObject[out_n++] = g_find_matches[g_find_cursor++];
    }
    *pulObjectCount = out_n;
    return CKR_OK;
}

static CK_RV mock_C_FindObjectsFinal(CK_SESSION_HANDLE hSession) {
    (void)hSession;
    return CKR_OK;
}

static CK_RV mock_C_WrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMech, CK_OBJECT_HANDLE hWrappingKey, CK_OBJECT_HANDLE hKey, CK_BYTE_PTR pWrappedKey, CK_ULONG_PTR pulWrappedKeyLen) {
    (void)hSession;
    (void)pMech;
    if (!g_logged_in || hWrappingKey != 100 || hKey != 200 || !pulWrappedKeyLen) return CKR_KEY_HANDLE_INVALID;
    if (pWrappedKey == NULL) {
        *pulWrappedKeyLen = (CK_ULONG)g_tmp_key_len;
        return CKR_OK;
    }
    if (*pulWrappedKeyLen < (CK_ULONG)g_tmp_key_len) return CKR_BUFFER_TOO_SMALL;
    for (size_t i = 0; i < g_tmp_key_len; ++i) {
        pWrappedKey[i] = (uint8_t)(g_tmp_key[i] ^ MOCK_KEK[i % sizeof(MOCK_KEK)]);
    }
    *pulWrappedKeyLen = (CK_ULONG)g_tmp_key_len;
    return CKR_OK;
}

static CK_RV mock_C_UnwrapKey(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMech, CK_OBJECT_HANDLE hUnwrappingKey, CK_BYTE_PTR pWrappedKey, CK_ULONG ulWrappedKeyLen, CK_ATTRIBUTE_PTR pTemplate, CK_ULONG ulAttrCount, CK_OBJECT_HANDLE_PTR phKey) {
    (void)hSession;
    (void)pMech;
    (void)pTemplate;
    (void)ulAttrCount;
    if (!g_logged_in || hUnwrappingKey != 100 || !pWrappedKey || ulWrappedKeyLen > sizeof(g_unwrapped_key) || !phKey) {
        return CKR_KEY_HANDLE_INVALID;
    }
    g_unwrapped_len = (size_t)ulWrappedKeyLen;
    for (size_t i = 0; i < g_unwrapped_len; ++i) {
        g_unwrapped_key[i] = (uint8_t)(pWrappedKey[i] ^ MOCK_KEK[i % sizeof(MOCK_KEK)]);
    }
    *phKey = 300;
    return CKR_OK;
}

static CK_FUNCTION_LIST g_fn_list;

MOCK_EXPORT CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR ppFunctionList) {
    if (!ppFunctionList) return CKR_FUNCTION_FAILED;
    memset(&g_fn_list, 0, sizeof(g_fn_list));
    g_fn_list.version.major = 3;
    g_fn_list.version.minor = 0;
    g_fn_list.C_Initialize = mock_C_Initialize;
    g_fn_list.C_Finalize = mock_C_Finalize;
    g_fn_list.C_GetFunctionList = C_GetFunctionList;
    g_fn_list.C_GetSlotList = mock_C_GetSlotList;
    g_fn_list.C_GetTokenInfo = mock_C_GetTokenInfo;
    g_fn_list.C_OpenSession = mock_C_OpenSession;
    g_fn_list.C_CloseSession = mock_C_CloseSession;
    g_fn_list.C_Login = mock_C_Login;
    g_fn_list.C_CreateObject = mock_C_CreateObject;
    g_fn_list.C_DestroyObject = mock_C_DestroyObject;
    g_fn_list.C_GetAttributeValue = mock_C_GetAttributeValue;
    g_fn_list.C_FindObjectsInit = mock_C_FindObjectsInit;
    g_fn_list.C_FindObjects = mock_C_FindObjects;
    g_fn_list.C_FindObjectsFinal = mock_C_FindObjectsFinal;
    g_fn_list.C_WrapKey = mock_C_WrapKey;
    g_fn_list.C_UnwrapKey = mock_C_UnwrapKey;
    *ppFunctionList = &g_fn_list;
    return CKR_OK;
}
