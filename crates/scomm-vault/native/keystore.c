#include "keystore.h"

#include <string.h>
#include <openssl/crypto.h>

#define SERVICE "ai.scomm.vault"

#if defined(_WIN32)

/* Windows: DPAPI for the signed-in user; the caller stores the result. */
#include <windows.h>
#include <dpapi.h>

static int blob_call(int protect, const char *id, const unsigned char *in, size_t in_len,
                     DATA_BLOB *out, long *detail)
{
    char entropy[sizeof(SERVICE) + 1 + VK_ID_MAX];
    DATA_BLOB data, extra;
    BOOL ok;

    memcpy(entropy, SERVICE ":", sizeof(SERVICE));
    memcpy(entropy + sizeof(SERVICE), id, strlen(id));
    data.pbData = (BYTE *)in;
    data.cbData = (DWORD)in_len;
    extra.pbData = (BYTE *)entropy;
    extra.cbData = (DWORD)(sizeof(SERVICE) + strlen(id));
    out->pbData = NULL;
    out->cbData = 0;
    ok = protect ? CryptProtectData(&data, NULL, &extra, NULL, NULL,
                                    CRYPTPROTECT_UI_FORBIDDEN, out)
                 : CryptUnprotectData(&data, NULL, &extra, NULL, NULL,
                                      CRYPTPROTECT_UI_FORBIDDEN, out);
    if (ok)
        return VK_OK;
    *detail = (long)GetLastError();
    /* The user's master key is gone or this is another user's blob. */
    if (!protect && (*detail == ERROR_INVALID_DATA || *detail == (long)NTE_BAD_KEY_STATE
                     || *detail == ERROR_INVALID_PARAMETER))
        return VK_LOST;
    return VK_UNAVAILABLE;
}

int scomm_vk_protect(const char *id, const unsigned char *key, unsigned char *blob,
                     size_t *blob_len, long *detail)
{
    DATA_BLOB out;
    int rc = blob_call(1, id, key, VK_KEY_LEN, &out, detail);

    if (rc != VK_OK)
        return rc;
    if (out.cbData > *blob_len) {
        rc = VK_UNAVAILABLE;
    } else {
        memcpy(blob, out.pbData, out.cbData);
        *blob_len = out.cbData;
    }
    LocalFree(out.pbData);
    return rc;
}

int scomm_vk_unprotect(const char *id, const unsigned char *blob, size_t blob_len,
                       unsigned char *key, long *detail)
{
    DATA_BLOB out;
    int rc = blob_call(0, id, blob, blob_len, &out, detail);

    if (rc != VK_OK)
        return rc;
    if (out.cbData == VK_KEY_LEN)
        memcpy(key, out.pbData, VK_KEY_LEN);
    else
        rc = VK_LOST;
    OPENSSL_cleanse(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return rc;
}

int scomm_vk_forget(const char *id, long *detail)
{
    (void)id;
    (void)detail;
    return VK_OK;
}

int scomm_vk_forget_all(long *detail)
{
    (void)detail;
    return VK_OK;
}

#elif defined(__APPLE__)

/*
 * macOS: a generic password in the user's login keychain. iOS: the app's own
 * keychain, readable after the first unlock and never moved to another device.
 */
#include <TargetConditionals.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

static CFMutableDictionaryRef item(const char *id)
{
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);

    if (query == NULL)
        return NULL;
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, CFSTR(SERVICE));
    if (id != NULL) {
        CFStringRef account = CFStringCreateWithCString(NULL, id, kCFStringEncodingASCII);

        if (account == NULL) {
            CFRelease(query);
            return NULL;
        }
        CFDictionarySetValue(query, kSecAttrAccount, account);
        CFRelease(account);
    }
    return query;
}

static int status_code(OSStatus status, long *detail)
{
    if (status == errSecSuccess)
        return VK_OK;
    *detail = (long)status;
    return status == errSecItemNotFound ? VK_LOST : VK_UNAVAILABLE;
}

int scomm_vk_protect(const char *id, const unsigned char *key, unsigned char *blob,
                     size_t *blob_len, long *detail)
{
    CFMutableDictionaryRef query = item(id);
    CFDataRef data;
    OSStatus status;

    (void)blob;
    if (query == NULL)
        return VK_UNAVAILABLE;
    data = CFDataCreateWithBytesNoCopy(NULL, key, VK_KEY_LEN, kCFAllocatorNull);
    if (data == NULL) {
        CFRelease(query);
        return VK_UNAVAILABLE;
    }
    CFDictionarySetValue(query, kSecValueData, data);
#if !TARGET_OS_OSX
    CFDictionarySetValue(query, kSecAttrAccessible,
                         kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
#endif
    status = SecItemAdd(query, NULL);
    CFRelease(data);
    CFRelease(query);
    *blob_len = 0;
    return status == errSecSuccess ? VK_OK : (status_code(status, detail), VK_UNAVAILABLE);
}

int scomm_vk_unprotect(const char *id, const unsigned char *blob, size_t blob_len,
                       unsigned char *key, long *detail)
{
    CFMutableDictionaryRef query = item(id);
    CFTypeRef found = NULL;
    OSStatus status;
    int rc;

    (void)blob;
    (void)blob_len;
    if (query == NULL)
        return VK_UNAVAILABLE;
    CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
    status = SecItemCopyMatching(query, &found);
    CFRelease(query);
    rc = status_code(status, detail);
    if (rc == VK_OK) {
        if (found != NULL && CFGetTypeID(found) == CFDataGetTypeID()
            && CFDataGetLength((CFDataRef)found) == VK_KEY_LEN)
            CFDataGetBytes((CFDataRef)found, CFRangeMake(0, VK_KEY_LEN), key);
        else
            rc = VK_LOST;
    }
    if (found != NULL)
        CFRelease(found);
    return rc;
}

static int forget(const char *id, long *detail)
{
    CFMutableDictionaryRef query = item(id);
    OSStatus status;

    if (query == NULL)
        return VK_UNAVAILABLE;
#if TARGET_OS_OSX
    /* The login keychain deletes one item per call unless told otherwise. */
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitAll);
#endif
    status = SecItemDelete(query);
    CFRelease(query);
    return status == errSecItemNotFound ? VK_OK : status_code(status, detail);
}

int scomm_vk_forget(const char *id, long *detail)
{
    return forget(id, detail);
}

int scomm_vk_forget_all(long *detail)
{
    return forget(NULL, detail);
}

#elif defined(__ANDROID__)

/*
 * Android: a non-exportable AES key in the Keystore wraps the vault key; the
 * caller stores the result. The Keystore has no C interface, so this calls
 * ai.scomm.crypto.VaultKeyStore, whose class only the application's class
 * loader finds: it is looked up when Java loads this library.
 */
#include <jni.h>

static JavaVM *vm;
static jclass store;
static jmethodID wrap, unwrap, forget_one, forget_every;

jint scomm_vk_jni_load(JavaVM *loader)
{
    JNIEnv *env = NULL;
    jclass found;

    if ((*loader)->GetEnv(loader, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;
    found = (*env)->FindClass(env, "ai/scomm/crypto/VaultKeyStore");
    if (found != NULL) {
        wrap = (*env)->GetStaticMethodID(env, found, "wrap", "(Ljava/lang/String;[B)[B");
        if (wrap != NULL)
            unwrap = (*env)->GetStaticMethodID(env, found, "unwrap", "(Ljava/lang/String;[B)[B");
        if (unwrap != NULL)
            forget_one = (*env)->GetStaticMethodID(env, found, "forget", "(Ljava/lang/String;)Z");
        if (forget_one != NULL)
            forget_every = (*env)->GetStaticMethodID(env, found, "forgetAll", "()Z");
        if (forget_every != NULL) {
            store = (*env)->NewGlobalRef(env, found);
            vm = store != NULL ? loader : NULL;
        }
        (*env)->DeleteLocalRef(env, found);
    }
    /* Without the class the library still loads; the vault is unavailable. */
    if ((*env)->ExceptionCheck(env))
        (*env)->ExceptionClear(env);
    return JNI_VERSION_1_6;
}

static JNIEnv *attach(int *attached)
{
    JNIEnv *env = NULL;

    *attached = 0;
    if (vm == NULL)
        return NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_OK)
        return env;
    if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK)
        return NULL;
    *attached = 1;
    return env;
}

static int failed(JNIEnv *env)
{
    if (!(*env)->ExceptionCheck(env))
        return 0;
    (*env)->ExceptionClear(env);
    return 1;
}

/*
 * Calls wrap or unwrap. The answer is an empty array when the Keystore no
 * longer has the key, and null when it cannot be used now.
 */
static int transform(jmethodID method, const char *id, const unsigned char *in, size_t in_len,
                     unsigned char *out, size_t *out_len, long *detail)
{
    int attached, rc = VK_UNAVAILABLE;
    JNIEnv *env = attach(&attached);
    jstring name = NULL;
    jbyteArray input = NULL, answer = NULL;
    static const jbyte zeros[VK_KEY_LEN];

    if (env == NULL) {
        *detail = -1;
        return VK_UNAVAILABLE;
    }
    if ((*env)->PushLocalFrame(env, 8) != 0) {
        failed(env);
        goto done;
    }
    name = (*env)->NewStringUTF(env, id);
    input = (*env)->NewByteArray(env, (jsize)in_len);
    if (name != NULL && input != NULL) {
        (*env)->SetByteArrayRegion(env, input, 0, (jsize)in_len, (const jbyte *)in);
        answer = (jbyteArray)(*env)->CallStaticObjectMethod(env, store, method, name, input);
    }
    if (failed(env) || answer == NULL) {
        *detail = -2;
    } else {
        jsize len = (*env)->GetArrayLength(env, answer);

        if (len == 0) {
            rc = VK_LOST;
        } else if ((size_t)len <= *out_len) {
            (*env)->GetByteArrayRegion(env, answer, 0, len, (jbyte *)out);
            *out_len = (size_t)len;
            rc = VK_OK;
        }
    }
    /* The vault key must not stay behind in the Java heap. */
    if (input != NULL && in_len == VK_KEY_LEN)
        (*env)->SetByteArrayRegion(env, input, 0, VK_KEY_LEN, zeros);
    if (answer != NULL && method == unwrap && rc == VK_OK && *out_len == VK_KEY_LEN)
        (*env)->SetByteArrayRegion(env, answer, 0, VK_KEY_LEN, zeros);
    failed(env);
    (*env)->PopLocalFrame(env, NULL);
done:
    if (attached)
        (*vm)->DetachCurrentThread(vm);
    return rc;
}

int scomm_vk_protect(const char *id, const unsigned char *key, unsigned char *blob,
                     size_t *blob_len, long *detail)
{
    int rc = transform(wrap, id, key, VK_KEY_LEN, blob, blob_len, detail);

    return rc == VK_LOST ? VK_UNAVAILABLE : rc;
}

int scomm_vk_unprotect(const char *id, const unsigned char *blob, size_t blob_len,
                       unsigned char *key, long *detail)
{
    size_t len = VK_KEY_LEN;
    int rc = transform(unwrap, id, blob, blob_len, key, &len, detail);

    return rc == VK_OK && len != VK_KEY_LEN ? VK_LOST : rc;
}

static int forget(const char *id, long *detail)
{
    int attached;
    JNIEnv *env = attach(&attached);
    jboolean ok = JNI_FALSE;

    if (env == NULL) {
        *detail = -1;
        return VK_UNAVAILABLE;
    }
    if (id == NULL) {
        ok = (*env)->CallStaticBooleanMethod(env, store, forget_every);
    } else {
        jstring name = (*env)->NewStringUTF(env, id);

        if (name != NULL) {
            ok = (*env)->CallStaticBooleanMethod(env, store, forget_one, name);
            (*env)->DeleteLocalRef(env, name);
        }
    }
    if (failed(env))
        ok = JNI_FALSE;
    if (attached)
        (*vm)->DetachCurrentThread(vm);
    if (!ok)
        *detail = -2;
    return ok ? VK_OK : VK_UNAVAILABLE;
}

int scomm_vk_forget(const char *id, long *detail)
{
    return forget(id, detail);
}

int scomm_vk_forget_all(long *detail)
{
    return forget(NULL, detail);
}

#elif defined(__linux__)

/*
 * Linux: the desktop keyring through libsecret, loaded at run time so the
 * library also starts where none is installed.
 */
#include <dlfcn.h>
#include <pthread.h>

typedef struct {
    unsigned int domain;
    int code;
    char *message;
} GErrorMin;

typedef struct {
    const char *name;
    int type; /* 0: string */
} SchemaAttribute;

/* SecretSchema of libsecret-1, whose layout is public and fixed. */
typedef struct {
    const char *name;
    int flags;
    SchemaAttribute attributes[32];
    int reserved;
    void *reserved1, *reserved2, *reserved3, *reserved4;
    void *reserved5, *reserved6, *reserved7;
} Schema;

static const Schema schema = {
    SERVICE, 0, {{"service", 0}, {"id", 0}, {NULL, 0}}, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
};

static struct {
    int (*store)(const Schema *, const char *, const char *, const char *, void *, GErrorMin **,
                 ...);
    char *(*lookup)(const Schema *, void *, GErrorMin **, ...);
    int (*clear)(const Schema *, void *, GErrorMin **, ...);
    void (*free_password)(char *);
    void (*free_error)(GErrorMin *);
} secret;
static int loaded;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void load(void)
{
    /* Never closed: GLib keeps threads and types of its own. */
    void *lib = dlopen("libsecret-1.so.0", RTLD_NOW | RTLD_LOCAL);
    void *glib = dlopen("libglib-2.0.so.0", RTLD_NOW | RTLD_LOCAL);

    if (lib == NULL || glib == NULL)
        return;
    *(void **)&secret.store = dlsym(lib, "secret_password_store_sync");
    *(void **)&secret.lookup = dlsym(lib, "secret_password_lookup_sync");
    *(void **)&secret.clear = dlsym(lib, "secret_password_clear_sync");
    *(void **)&secret.free_password = dlsym(lib, "secret_password_free");
    *(void **)&secret.free_error = dlsym(glib, "g_error_free");
    loaded = secret.store != NULL && secret.lookup != NULL && secret.clear != NULL
        && secret.free_password != NULL && secret.free_error != NULL;
}

static int ready(long *detail)
{
    pthread_once(&once, load);
    if (!loaded)
        *detail = -1;
    return loaded;
}

static int refused(GErrorMin *error, long *detail)
{
    if (error == NULL)
        return 0;
    *detail = error->code != 0 ? error->code : -2;
    secret.free_error(error);
    return 1;
}

int scomm_vk_protect(const char *id, const unsigned char *key, unsigned char *blob,
                     size_t *blob_len, long *detail)
{
    static const char hex[] = "0123456789abcdef";
    char text[2 * VK_KEY_LEN + 1];
    GErrorMin *error = NULL;
    int i, stored;

    (void)blob;
    if (!ready(detail))
        return VK_UNAVAILABLE;
    for (i = 0; i < VK_KEY_LEN; i++) {
        text[2 * i] = hex[key[i] >> 4];
        text[2 * i + 1] = hex[key[i] & 15];
    }
    text[2 * VK_KEY_LEN] = '\0';
    stored = secret.store(&schema, "default", "Scomm vault", text, NULL, &error, "service",
                          SERVICE, "id", id, (char *)NULL);
    OPENSSL_cleanse(text, sizeof(text));
    *blob_len = 0;
    if (refused(error, detail) || !stored)
        return VK_UNAVAILABLE;
    return VK_OK;
}

static int digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

int scomm_vk_unprotect(const char *id, const unsigned char *blob, size_t blob_len,
                       unsigned char *key, long *detail)
{
    GErrorMin *error = NULL;
    char *text;
    int i, rc = VK_OK;

    (void)blob;
    (void)blob_len;
    if (!ready(detail))
        return VK_UNAVAILABLE;
    text = secret.lookup(&schema, NULL, &error, "service", SERVICE, "id", id, (char *)NULL);
    if (refused(error, detail))
        return VK_UNAVAILABLE;
    if (text == NULL)
        return VK_LOST;
    if (strlen(text) != 2 * VK_KEY_LEN)
        rc = VK_LOST;
    for (i = 0; rc == VK_OK && i < VK_KEY_LEN; i++) {
        int high = digit(text[2 * i]), low = digit(text[2 * i + 1]);

        if (high < 0 || low < 0)
            rc = VK_LOST;
        else
            key[i] = (unsigned char)(high << 4 | low);
    }
    secret.free_password(text); /* wipes it */
    return rc;
}

int scomm_vk_forget(const char *id, long *detail)
{
    GErrorMin *error = NULL;

    if (!ready(detail))
        return VK_UNAVAILABLE;
    secret.clear(&schema, NULL, &error, "service", SERVICE, "id", id, (char *)NULL);
    return refused(error, detail) ? VK_UNAVAILABLE : VK_OK;
}

int scomm_vk_forget_all(long *detail)
{
    GErrorMin *error = NULL;

    if (!ready(detail))
        return VK_UNAVAILABLE;
    secret.clear(&schema, NULL, &error, "service", SERVICE, (char *)NULL);
    return refused(error, detail) ? VK_UNAVAILABLE : VK_OK;
}

#else
#error "no key store for this platform"
#endif
