#include "napi_hook.h"
#include "inline_hook.h"
extern "C" int nexuslab_linux_hook_start_dynamic(const char* runtimeDir);

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <mutex>
#include <atomic>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>
#include <pthread.h>
#include <new>

extern "C" {
int nexuslab_linux_hook_take_send(char* cmdBuf, size_t cmdCap, void* bodyBuf, size_t bodyCap, uint32_t* requestId, uint32_t* flags, size_t* bodyLenOut, int timeoutMs);
int nexuslab_linux_hook_send_reply(uint32_t requestId, int32_t status, const void* body, uint32_t bodyLen);
int nexuslab_linux_hook_is_logged_in(void);
int nexuslab_linux_hook_send_recv_packet(const char* cmd, uint32_t seq, const char* uin, const void* body, uint32_t bodyLen);
int nexuslab_linux_hook_login_uin(char* out, size_t cap);
}
#include <cstdarg>
#include <fcntl.h>

namespace nexuslab_napi {
namespace {

typedef struct napi_env__* napi_env;
typedef struct napi_value__* napi_value;
typedef struct napi_callback_info__* napi_callback_info;
typedef struct napi_ref__* napi_ref;
typedef struct napi_deferred__* napi_deferred;
typedef struct napi_handle_scope__* napi_handle_scope;
typedef napi_value (*napi_callback)(napi_env, napi_callback_info);

typedef int (*CreateFunctionFn)(napi_env, const char*, size_t, napi_callback, void*, napi_value*);
typedef struct napi_threadsafe_function__* napi_threadsafe_function;
typedef struct napi_ref__* napi_ref_t;
typedef void (*ThreadsafeCallJsFn)(napi_env, napi_value, void*, void*);
typedef int (*CreateThreadsafeFn)(napi_env, napi_value, napi_value, napi_value, size_t, size_t, void*, void*, void*, ThreadsafeCallJsFn, napi_threadsafe_function*);
typedef int (*ReleaseThreadsafeFn)(napi_threadsafe_function, int);
typedef int (*CallThreadsafeFn)(napi_threadsafe_function, void*, int);
typedef int (*CreateReferenceFn)(napi_env, napi_value, uint32_t, napi_ref_t*);
typedef int (*GetReferenceValueFn)(napi_env, napi_ref_t, napi_value*);
typedef int (*GetGlobalFnT)(napi_env, napi_value*);
typedef int (*CallFunctionFn)(napi_env, napi_value, napi_value, size_t, const napi_value*, napi_value*);
typedef int (*CreateBufferCopyFn)(napi_env, size_t, const void*, void**, napi_value*);
constexpr size_t NAPI_AUTO_LENGTH = static_cast<size_t>(-1);
typedef int (*GetValueDoubleFnT)(napi_env, napi_value, double*);
typedef int (*GetValueBoolFn)(napi_env, napi_value, bool*);
typedef int (*GetPropertyNamesFn)(napi_env, napi_value, napi_value*);
typedef int (*IsArrayFn)(napi_env, napi_value, bool*);
typedef int (*GetPropertyFn)(napi_env, napi_value, napi_value, napi_value*);
typedef int (*NapiUnwrapFn)(napi_env, napi_value, void**);
typedef int (*GetCbInfoFn)(napi_env, napi_callback_info, size_t*, napi_value*, napi_value*, void**);
typedef int (*GetValueStringUtf8Fn)(napi_env, napi_value, char*, size_t, size_t*);
typedef int (*GetValueStringLatin1Fn)(napi_env, napi_value, char*, size_t, size_t*);
typedef int (*TypeofFn)(napi_env, napi_value, int*);
typedef int (*GetValueExternalFn)(napi_env, napi_value, void**);
typedef int (*CreateExternalFn)(napi_env, void*, napi_value*);
typedef int (*CreateArrayFn)(napi_env, uint32_t, napi_value*);
typedef int (*CreateObjectFn)(napi_env, napi_value*);
typedef int (*SetNamedPropertyFn)(napi_env, napi_value, const char*, napi_value);
typedef int (*GetNamedPropertyFn)(napi_env, napi_value, const char*, napi_value*);
typedef int (*GetElementFn)(napi_env, napi_value, uint32_t, napi_value*);
typedef int (*SetElementFn)(napi_env, napi_value, uint32_t, napi_value);
typedef int (*CreateStringUtf8Fn)(napi_env, const char*, size_t, napi_value*);
typedef int (*GetArrayLengthFn)(napi_env, napi_value, uint32_t*);
typedef int (*GetValueUint32Fn)(napi_env, napi_value, uint32_t*);
typedef int (*GetValueInt32Fn)(napi_env, napi_value, int32_t*);
typedef int (*CreateUint32Fn)(napi_env, uint32_t, napi_value*);
typedef int (*CreateInt32Fn)(napi_env, int32_t, napi_value*);

typedef int (*IsBufferFn)(napi_env, napi_value, bool*);
typedef int (*GetBufferInfoFn)(napi_env, napi_value, void**, size_t*);
typedef int (*CreateBufferFn)(napi_env, void*, size_t, napi_value*, void**);
typedef int (*CreateArraybufferFn)(napi_env, size_t, void**, napi_value*);
typedef int (*GetArraybufferInfoFn)(napi_env, napi_value, void**, size_t*);

typedef int (*GetTypedarrayInfoFn)(napi_env, int, napi_value, size_t*, void**, void**, size_t*);
typedef int (*IsTypedarrayFn)(napi_env, napi_value, bool*);

typedef void (*ThrowErrorFn)(napi_env, const char*, const char*);
typedef int (*IsPromiseFn)(napi_env, napi_value, bool*);
typedef int (*GetLastExceptionFn)(napi_env, napi_value*);
typedef int (*CoerceToStringFn)(napi_env, napi_value, napi_value*);
typedef int (*StrictEqualsFn)(napi_env, napi_value, napi_value, bool*);
typedef int (*DeleteReferenceFn)(napi_env, napi_ref_t);
typedef int (*GetUndefinedFn)(napi_env, napi_value*);
typedef struct {
    const char* utf8name;
    napi_value name;
    napi_callback method;
    napi_callback getter;
    napi_callback setter;
    napi_value value;
    int attributes;
    void* data;
} napi_property_descriptor;

typedef int (*DefinePropertiesFn)(napi_env, napi_value, size_t, const napi_property_descriptor*);
typedef napi_value (*GetGlobalFn)(napi_env, napi_value*);
typedef napi_value (*GetUndefinedValueFn)(napi_env);

typedef int (*OpenHandleScopeFn)(napi_env, napi_handle_scope*);
typedef int (*CloseHandleScopeFn)(napi_env, napi_handle_scope);

struct NapiApi {
    CreateFunctionFn createFunction = nullptr;
    GetCbInfoFn getCbInfo = nullptr;
    GetValueStringUtf8Fn getValueStringUtf8 = nullptr;
    GetValueStringLatin1Fn getValueStringLatin1 = nullptr;
    TypeofFn typeOf = nullptr;
    CreateArrayFn createArray = nullptr;
    CreateObjectFn createObject = nullptr;
    SetNamedPropertyFn setNamedProperty = nullptr;
    GetNamedPropertyFn getNamedProperty = nullptr;
    GetElementFn getElement = nullptr;
    SetElementFn setElement = nullptr;
    CreateStringUtf8Fn createStringUtf8 = nullptr;
    GetArrayLengthFn getArrayLength = nullptr;
    GetValueUint32Fn getValueUint32 = nullptr;
    GetValueInt32Fn getValueInt32 = nullptr;
    CreateUint32Fn createUint32 = nullptr;
    CreateInt32Fn createInt32 = nullptr;
    IsBufferFn isBuffer = nullptr;
    GetBufferInfoFn getBufferInfo = nullptr;
    CreateBufferFn createBuffer = nullptr;
    IsTypedarrayFn isTypedarray = nullptr;
    GetTypedarrayInfoFn getTypedarrayInfo = nullptr;
    ThrowErrorFn throwError = nullptr;
    DefinePropertiesFn defineProperties = nullptr;
    CreateThreadsafeFn createThreadsafe = nullptr;
    CallThreadsafeFn callThreadsafe = nullptr;
    ReleaseThreadsafeFn releaseThreadsafe = nullptr;
    CreateReferenceFn createReference = nullptr;
    GetReferenceValueFn getReferenceValue = nullptr;
    GetGlobalFnT getGlobal = nullptr;
    CallFunctionFn callFunction = nullptr;
    NapiUnwrapFn unwrap = nullptr;
    CreateBufferCopyFn createBufferCopy = nullptr;
    GetUndefinedFn getUndefined = nullptr;
    IsArrayFn isArray = nullptr;
    GetPropertyFn getProperty = nullptr;
    GetPropertyNamesFn getPropertyNames = nullptr;
    GetValueDoubleFnT getValueDoubleFn = nullptr;
    GetValueBoolFn getValueBool = nullptr;
    GetLastExceptionFn getLastException = nullptr;
    CoerceToStringFn coerceToString = nullptr;
    StrictEqualsFn strictEquals = nullptr;
    DeleteReferenceFn deleteReference = nullptr;
    IsPromiseFn isPromise = nullptr;
    OpenHandleScopeFn openHandleScope = nullptr;
    CloseHandleScopeFn closeHandleScope = nullptr;
};

NapiApi g_api;
std::atomic<int> g_apiState{0};

void* ResolveSymbol(const char* name) {
    void* handle = dlopen(nullptr, RTLD_NOW | RTLD_GLOBAL);
    if (handle == nullptr) {
        return nullptr;
    }
    return dlsym(handle, name);
}

bool LoadNapiApi() {
    if (g_apiState.load() == 2) {
        return true;
    }
    if (g_apiState.load() == 1) {
        return false;
    }
    g_apiState.store(1);

#define NEXUS_BIND(field, symbol) \
    g_api.field = reinterpret_cast<decltype(g_api.field)>(ResolveSymbol(symbol)); \
    if (g_api.field == nullptr) { return false; }

    NEXUS_BIND(createFunction, "napi_create_function")
    NEXUS_BIND(getCbInfo, "napi_get_cb_info")
    NEXUS_BIND(getValueStringUtf8, "napi_get_value_string_utf8")
    g_api.getValueStringLatin1 = reinterpret_cast<decltype(g_api.getValueStringLatin1)>(ResolveSymbol("napi_get_value_string_latin1"));
    NEXUS_BIND(typeOf, "napi_typeof")
    NEXUS_BIND(createArray, "napi_create_array")
    NEXUS_BIND(createObject, "napi_create_object")
    NEXUS_BIND(setNamedProperty, "napi_set_named_property")
    NEXUS_BIND(getNamedProperty, "napi_get_named_property")
    NEXUS_BIND(getElement, "napi_get_element")
    NEXUS_BIND(setElement, "napi_set_element")
    NEXUS_BIND(createStringUtf8, "napi_create_string_utf8")
    NEXUS_BIND(getArrayLength, "napi_get_array_length")
    NEXUS_BIND(getValueUint32, "napi_get_value_uint32")
    NEXUS_BIND(getValueInt32, "napi_get_value_int32")
    NEXUS_BIND(createUint32, "napi_create_uint32")
    NEXUS_BIND(createInt32, "napi_create_int32")
    NEXUS_BIND(isBuffer, "napi_is_buffer")
    NEXUS_BIND(getBufferInfo, "napi_get_buffer_info")
    NEXUS_BIND(createBuffer, "napi_create_buffer")
    NEXUS_BIND(isTypedarray, "napi_is_typedarray")
    NEXUS_BIND(getTypedarrayInfo, "napi_get_typedarray_info")
    NEXUS_BIND(throwError, "napi_throw_error")
    NEXUS_BIND(defineProperties, "napi_define_properties")
    NEXUS_BIND(createThreadsafe, "napi_create_threadsafe_function")
    NEXUS_BIND(callThreadsafe, "napi_call_threadsafe_function")
    NEXUS_BIND(releaseThreadsafe, "napi_release_threadsafe_function")
    NEXUS_BIND(createReference, "napi_create_reference")
    NEXUS_BIND(getReferenceValue, "napi_get_reference_value")
    NEXUS_BIND(getGlobal, "napi_get_global")
    NEXUS_BIND(callFunction, "napi_call_function")
    NEXUS_BIND(createBufferCopy, "napi_create_buffer_copy")
    NEXUS_BIND(getUndefined, "napi_get_undefined")
    NEXUS_BIND(isArray, "napi_is_array")
    NEXUS_BIND(getProperty, "napi_get_property")
    NEXUS_BIND(getPropertyNames, "napi_get_property_names")
    NEXUS_BIND(getValueDoubleFn, "napi_get_value_double")
    NEXUS_BIND(getLastException, "napi_get_and_clear_last_exception")
    NEXUS_BIND(coerceToString, "napi_coerce_to_string")
    g_api.strictEquals = reinterpret_cast<decltype(g_api.strictEquals)>(ResolveSymbol("napi_strict_equals"));
    g_api.deleteReference = reinterpret_cast<decltype(g_api.deleteReference)>(ResolveSymbol("napi_delete_reference"));
    NEXUS_BIND(isPromise, "napi_is_promise")
    NEXUS_BIND(unwrap, "napi_unwrap")
    NEXUS_BIND(openHandleScope, "napi_open_handle_scope")
    NEXUS_BIND(closeHandleScope, "napi_close_handle_scope")

#undef NEXUS_BIND

    g_apiState.store(2);
    return true;
}



void LogLine(const char* format, ...);
CreateFunctionFn g_origCreateFunction = nullptr;
CreateStringUtf8Fn g_origCreateStringUtf8 = nullptr;
char g_bigString[400000];
std::atomic<size_t> g_bigStringLen{0};
constexpr int kRawCacheSlots = 4;
struct RawStringCache { char* data; size_t len; napi_ref_t ref; };
static RawStringCache g_rawCache[kRawCacheSlots] = {};
static std::atomic<int> g_rawCacheNext{0};
int HookedCreateStringUtf8(napi_env env, const char* str, size_t length, napi_value* result) {
    if (g_origCreateStringUtf8 == nullptr) {
        return 1;
    }
    const int rc = g_origCreateStringUtf8(env, str, length, result);
    if (rc == 0 && str != nullptr && result != nullptr && *result != nullptr &&
        g_api.createReference != nullptr &&
        length >= 16 && length <= 512u * 1024u) {
        const int slot = g_rawCacheNext.fetch_add(1) % kRawCacheSlots;
        RawStringCache& e = g_rawCache[slot];
        char* copy = static_cast<char*>(malloc(length));
        if (copy != nullptr) {
            memcpy(copy, str, length);
            if (e.data != nullptr) {
                free(e.data);
            }
            if (e.ref != nullptr && g_api.deleteReference != nullptr) {
                g_api.deleteReference(env, e.ref);
            }
            e.data = copy;
            e.len = length;
            e.ref = nullptr;
            napi_ref_t ref = nullptr;
            int refRc = -1;
            if (g_api.createReference(env, *result, 1, &ref) == 0) {
                e.ref = ref;
                refRc = 0;
            }
            static std::atomic<int> s_rawcapLog{0};
            if (s_rawcapLog.fetch_add(1) < 12) {
                LogLine("[rawcap] len=%zu refrc=%d", length, refRc);
            }
        }
    }
    if (str != nullptr && length >= 4096 && length <= sizeof(g_bigString)) {
        memcpy(g_bigString, str, length);
        g_bigStringLen.store(length);
        char hex[80];
        size_t ho = 0;
        hex[0] = 0;
        for (size_t i = 0; i < length && i < 24; ++i) {
            ho += static_cast<size_t>(snprintf(hex + ho, sizeof(hex) - ho, "%02x", static_cast<unsigned char>(str[i])));
        }
        LogLine("[bigstr] len=%zu hex=%.48s", length, hex);
    }
    return rc;
}
std::atomic<int> g_hookedCount{0};
std::mutex g_nameMutex;

struct CapturedTarget {
    std::string name;
    napi_callback original;
};
std::vector<CapturedTarget> g_captured;

const char* const kInterestingNames[] = {
    "SendSSORequestInternal",
    "SendSSORequest",
    "SendRequest",
    "LoginRequest",
    "RecvPacket",
    "SendPacket",
};

bool IsInterestingName(const char* name, size_t length) {
    if (name == nullptr || length == 0) {
        return false;
    }
    for (const char* candidate : kInterestingNames) {
        const size_t candidateLength = std::strlen(candidate);
        if (candidateLength == length && std::memcmp(name, candidate, length) == 0) {
            return true;
        }
    }
    return false;
}

void LogLine(const char* format, ...) {
    char buffer[4096];
    va_list args;
    va_start(args, format);
    std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    const int fd = ::open("/tmp/nexuslab-napi-hook.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd >= 0) {
        ::write(fd, buffer, std::strlen(buffer));
        ::write(fd, "\n", 1);
        ::close(fd);
    }
}

DefinePropertiesFn g_origDefineProperties = nullptr;

napi_value CaptureReplacement(napi_env env, napi_callback_info info) {
    return nullptr;
}
static char g_pushNames[8][40] = {
    "onDispatchPush",
    "onDispatchPushWithJson",
    "onMsfPush",
    "onSendSSOReply",
    "onSendOidbReply",
    "onNetReply",
    "onDispatchRequestReply",
    "",
};
std::atomic<uint32_t> g_pushSeq{1};
napi_value PushProbeCb(napi_env env, napi_callback_info info) {
    size_t argc = 6;
    napi_value argv[6] = { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr };
    void* data = nullptr;
    if (g_api.getCbInfo != nullptr) {
        g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    }
    if (argc > 6) {
        argc = 6;
    }
    const char* mname = data != nullptr ? static_cast<const char*>(data) : "?";
    char line[512];
    size_t off = static_cast<size_t>(snprintf(line, sizeof(line), "[pushprobe] %s argc=%zu", mname, argc));
    char cmdBuf[160];
    cmdBuf[0] = 0;
    const void* bodyHit = nullptr;
    size_t bodyLen = 0;
    for (size_t i = 0; i < argc && off + 100 < sizeof(line); ++i) {
        int32_t t = -1;
        if (argv[i] != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, argv[i], &t);
        }
        if (t == 4 && g_api.getValueStringUtf8 != nullptr) {
            char s[160];
            s[0] = 0;
            size_t n = 0;
            g_api.getValueStringUtf8(env, argv[i], s, sizeof(s) - 1, &n);
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, " a%zu=str(%zu)%.100s", i, n, s));
            if (cmdBuf[0] == 0 && strstr(s, "MsgPush") != nullptr) {
                snprintf(cmdBuf, sizeof(cmdBuf), "%s", s);
            }
        } else if (t == 6 && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr &&
                   g_api.typeOf(env, argv[i], &t) == 0) {
            bool ib = false;
            g_api.isBuffer(env, argv[i], &ib);
            if (ib) {
                void* bd = nullptr;
                size_t bl = 0;
                g_api.getBufferInfo(env, argv[i], &bd, &bl);
                const uint8_t* bp = static_cast<const uint8_t*>(bd);
                off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, " a%zu=buf(%zu)%02x%02x%02x%02x",
                                                    i, bl,
                                                    bl > 0 && bp ? bp[0] : 0,
                                                    bl > 1 && bp ? bp[1] : 0,
                                                    bl > 2 && bp ? bp[2] : 0,
                                                    bl > 3 && bp ? bp[3] : 0));
                if (bodyHit == nullptr && bl > 0) {
                    bodyHit = bd;
                    bodyLen = bl;
                }
            } else {
                off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, " a%zu=obj", i));
            }
        } else {
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, " a%zu=type%d", i, t));
        }
    }
    LogLine("%s", line);
    if (cmdBuf[0] != 0 && bodyHit != nullptr) {
        char uin[24];
        uin[0] = 0;
        nexuslab_linux_hook_login_uin(uin, sizeof(uin));
        const int rc = nexuslab_linux_hook_send_recv_packet(cmdBuf, g_pushSeq.fetch_add(1), uin, bodyHit, static_cast<uint32_t>(bodyLen));
        LogLine("[pushprobe] forward cmd=%.80s len=%zu uin=%s rc=%d", cmdBuf, bodyLen, uin, rc);
    }
    return nullptr;
}

void LogObjectTree(napi_env env, napi_value obj, int depth, int maxDepth) {
    if (obj == nullptr || depth > maxDepth || g_api.getPropertyNames == nullptr) {
        return;
    }
    napi_value names = nullptr;
    if (g_api.getPropertyNames(env, obj, &names) != 0 || names == nullptr) {
        return;
    }
    uint32_t n = 0;
    g_api.getArrayLength(env, names, &n);
    char line[3200];
    size_t off = static_cast<size_t>(snprintf(line, sizeof(line), "[tree%d(%u)] ", depth, n));
    uint32_t recurseIdx[8];
    int recurseCount = 0;
    for (uint32_t i = 0; i < n && i < 60 && off + 70 < sizeof(line); ++i) {
        napi_value key = nullptr;
        g_api.getElement(env, names, i, &key);
        char ks[40];
        ks[0] = 0;
        size_t kn = 0;
        if (key != nullptr && g_api.getValueStringUtf8 != nullptr) {
            g_api.getValueStringUtf8(env, key, ks, sizeof(ks) - 1, &kn);
        }
        napi_value val = nullptr;
        if (key != nullptr && g_api.getProperty != nullptr) {
            g_api.getProperty(env, obj, key, &val);
        }
        int32_t vt = -1;
        if (val != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, val, &vt);
        }
        if (vt == 4 && g_api.getValueStringUtf8 != nullptr) {
            char vs[64];
            vs[0] = 0;
            size_t vn = 0;
            g_api.getValueStringUtf8(env, val, vs, sizeof(vs) - 1, &vn);
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, "%s=s:%.48s;", ks, vs));
        } else if (vt == 3 && g_api.getValueDoubleFn != nullptr) {
            double d = 0;
            g_api.getValueDoubleFn(env, val, &d);
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, "%s=%lld;", ks, static_cast<long long>(d)));
        } else if (vt == 2) {
            bool bv = false;
            if (g_api.getValueBool != nullptr) {
                g_api.getValueBool(env, val, &bv);
            }
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, "%s=%s;", ks, bv ? "true" : "false"));
        } else if (vt == 6) {
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, "%s=obj;", ks));
            if (recurseCount < 8 && depth < maxDepth) {
                recurseIdx[recurseCount++] = i;
            }
        } else if (vt == 7) {
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, "%s=fn;", ks));
        } else {
            off += static_cast<size_t>(snprintf(line + off, sizeof(line) - off, "%s=t%d;", ks, vt));
        }
    }
    LogLine("%s", line);
    for (int r = 0; r < recurseCount && depth < maxDepth; ++r) {
        napi_value key = nullptr;
        napi_value val = nullptr;
        g_api.getElement(env, names, recurseIdx[r], &key);
        if (key != nullptr && g_api.getProperty != nullptr) {
            g_api.getProperty(env, obj, key, &val);
        }
        if (val != nullptr) {
            LogObjectTree(env, val, depth + 1, maxDepth);
        }
    }
}
static void PbVarint(std::vector<uint8_t>& o, uint64_t v) {
    while (v >= 0x80) {
        o.push_back(static_cast<uint8_t>(v | 0x80));
        v >>= 7;
    }
    o.push_back(static_cast<uint8_t>(v));
}
static void PbKey(std::vector<uint8_t>& o, uint32_t f, uint32_t wt) {
    PbVarint(o, (static_cast<uint64_t>(f) << 3) | wt);
}
static void PbUint(std::vector<uint8_t>& o, uint32_t f, uint64_t v) {
    PbKey(o, f, 0);
    PbVarint(o, v);
}
static void PbBlob(std::vector<uint8_t>& o, uint32_t f, const void* d, size_t n) {
    PbKey(o, f, 2);
    PbVarint(o, n);
    if (n > 0 && d != nullptr) {
        const uint8_t* p = static_cast<const uint8_t*>(d);
        o.insert(o.end(), p, p + n);
    }
}
static void PbStr(std::vector<uint8_t>& o, uint32_t f, const char* s) {
    PbBlob(o, f, s, s != nullptr ? strlen(s) : 0);
}
static bool GetPropStr(napi_env env, napi_value obj, const char* name, char* out, size_t cap) {
    if (obj == nullptr || g_api.getNamedProperty == nullptr || g_api.getValueStringUtf8 == nullptr) {
        return false;
    }
    napi_value v = nullptr;
    if (g_api.getNamedProperty(env, obj, name, &v) != 0 || v == nullptr) {
        return false;
    }
    int32_t t = -1;
    g_api.typeOf(env, v, &t);
    if (t != 4) {
        return false;
    }
    size_t n = 0;
    g_api.getValueStringUtf8(env, v, out, cap - 1, &n);
    out[n < cap ? n : cap - 1] = 0;
    return true;
}
static long long GetPropInt(napi_env env, napi_value obj, const char* name) {
    if (obj == nullptr || g_api.getNamedProperty == nullptr) {
        return 0;
    }
    napi_value v = nullptr;
    if (g_api.getNamedProperty(env, obj, name, &v) != 0 || v == nullptr) {
        return 0;
    }
    int32_t t = -1;
    g_api.typeOf(env, v, &t);
    if (t == 3 && g_api.getValueDoubleFn != nullptr) {
        double d = 0;
        g_api.getValueDoubleFn(env, v, &d);
        return static_cast<long long>(d);
    }
    if (t == 4 && g_api.getValueStringUtf8 != nullptr) {
        char s[40];
        s[0] = 0;
        size_t n = 0;
        g_api.getValueStringUtf8(env, v, s, sizeof(s) - 1, &n);
        return strtoll(s, nullptr, 10);
    }
    return 0;
}
static char g_lastForwardedMsgId[40] = {0};
static void TryForwardIncomingMessage(napi_env env, napi_value msgObj) {
    char senderUid[96];
    senderUid[0] = 0;
    if (!GetPropStr(env, msgObj, "senderUid", senderUid, sizeof(senderUid)) || senderUid[0] == 0) {
        return;
    }
    char msgIdS[40];
    msgIdS[0] = 0;
    GetPropStr(env, msgObj, "msgId", msgIdS, sizeof(msgIdS));
    if (msgIdS[0] == 0 || strcmp(msgIdS, g_lastForwardedMsgId) == 0) {
        return;
    }
    const long long chatType = GetPropInt(env, msgObj, "chatType");
    const uint32_t senderUin = static_cast<uint32_t>(GetPropInt(env, msgObj, "senderUin"));
    const uint32_t msgTime = static_cast<uint32_t>(GetPropInt(env, msgObj, "msgTime"));
    const uint32_t clientSeq = static_cast<uint32_t>(GetPropInt(env, msgObj, "clientSeq"));
    const uint32_t msgSeq = static_cast<uint32_t>(GetPropInt(env, msgObj, "msgSeq"));
    const uint64_t msgId = strtoull(msgIdS, nullptr, 10);
    std::vector<uint8_t> rh;
    PbUint(rh, 1, senderUin);
    PbStr(rh, 2, senderUid);
    if (chatType == 2) {
        char peerUinS[32];
        peerUinS[0] = 0;
        GetPropStr(env, msgObj, "peerUin", peerUinS, sizeof(peerUinS));
        char peerName[256];
        peerName[0] = 0;
        GetPropStr(env, msgObj, "peerName", peerName, sizeof(peerName));
        char memberName[128];
        memberName[0] = 0;
        GetPropStr(env, msgObj, "sendMemberName", memberName, sizeof(memberName));
        if (memberName[0] == 0) {
            GetPropStr(env, msgObj, "sendNickName", memberName, sizeof(memberName));
        }
        std::vector<uint8_t> grp;
        PbUint(grp, 1, static_cast<uint64_t>(strtoull(peerUinS, nullptr, 10)));
        if (memberName[0] != 0) {
            PbBlob(grp, 4, memberName, strlen(memberName));
            PbUint(grp, 5, 2);
        }
        if (peerName[0] != 0) {
            PbStr(grp, 7, peerName);
        }
        PbBlob(rh, 8, grp.data(), grp.size());
    }
    std::vector<uint8_t> ch;
    const uint32_t wireType = chatType == 1 ? 166u : 82u;
    PbUint(ch, 1, wireType);
    PbUint(ch, 2, 0);
    PbUint(ch, 4, static_cast<uint32_t>(msgId & 0xffffffffULL));
    PbUint(ch, 5, chatType == 2 ? msgSeq : clientSeq);
    PbUint(ch, 6, msgTime);
    PbUint(ch, 11, msgSeq);
    std::vector<uint8_t> rt;
    napi_value elems = nullptr;
    if (g_api.getNamedProperty != nullptr && g_api.getNamedProperty(env, msgObj, "elements", &elems) == 0 &&
        elems != nullptr) {
        uint32_t cnt = 0;
        g_api.getArrayLength(env, elems, &cnt);
        for (uint32_t i = 0; i < cnt && i < 32; ++i) {
            napi_value el = nullptr;
            g_api.getElement(env, elems, i, &el);
            if (el == nullptr) {
                continue;
            }
            const long long et = GetPropInt(env, el, "elementType");
            std::vector<uint8_t> eb;
            if (et == 1) {
                napi_value te = nullptr;
                if (g_api.getNamedProperty(env, el, "textElement", &te) == 0 && te != nullptr) {
                    char content[2048];
                    content[0] = 0;
                    GetPropStr(env, te, "content", content, sizeof(content));
                    std::vector<uint8_t> tb;
                    PbStr(tb, 1, content);
                    const long long atType = GetPropInt(env, te, "atType");
                    char atUidS[24];
                    atUidS[0] = 0;
                    GetPropStr(env, te, "atUid", atUidS, sizeof(atUidS));
                    char atNtUidS[96];
                    atNtUidS[0] = 0;
                    GetPropStr(env, te, "atNtUid", atNtUidS, sizeof(atNtUidS));
                    if (atType != 0 || atNtUidS[0] != 0) {
                        std::vector<uint8_t> mr;
                        PbUint(mr, 3, atType != 0 ? atType : 1);
                        const uint64_t atUin = strtoull(atUidS, nullptr, 10);
                        if (atUin != 0) {
                            PbUint(mr, 4, atUin);
                        }
                        if (atNtUidS[0] != 0) {
                            PbStr(mr, 9, atNtUidS);
                        }
                        PbBlob(tb, 12, mr.data(), mr.size());
                    }
                    PbBlob(eb, 1, tb.data(), tb.size());
                }
            } else if (et == 2) {
                napi_value fe = nullptr;
                if (g_api.getNamedProperty(env, el, "faceElement", &fe) == 0 && fe != nullptr) {
                    long long faceIndex = GetPropInt(env, fe, "faceIndex");
                    if (faceIndex == 0) {
                        faceIndex = GetPropInt(env, fe, "faceId");
                    }
                    std::vector<uint8_t> fb;
                    PbUint(fb, 1, static_cast<uint32_t>(faceIndex));
                    PbBlob(eb, 2, fb.data(), fb.size());
                }
            }
            if (!eb.empty()) {
                PbBlob(rt, 2, eb.data(), eb.size());
            }
        }
    }
    std::vector<uint8_t> mb;
    PbBlob(mb, 1, rt.data(), rt.size());
    std::vector<uint8_t> pmb;
    PbBlob(pmb, 1, rh.data(), rh.size());
    PbBlob(pmb, 2, ch.data(), ch.size());
    PbBlob(pmb, 3, mb.data(), mb.size());
    std::vector<uint8_t> pm;
    PbBlob(pm, 1, pmb.data(), pmb.size());
    char uin[24];
    uin[0] = 0;
    nexuslab_linux_hook_login_uin(uin, sizeof(uin));
    const int rc = nexuslab_linux_hook_send_recv_packet("trpc.msg.olpush.OlPushService.MsgPush",
                                                        g_pushSeq.fetch_add(1), uin, pm.data(),
                                                        static_cast<uint32_t>(pm.size()));
    snprintf(g_lastForwardedMsgId, sizeof(g_lastForwardedMsgId), "%s", msgIdS);
    LogLine("[push] MsgPush forwarded bytes=%zu uin=%s rc=%d chatType=%lld senderUin=%u",
            pm.size(), uin, rc, chatType, senderUin);
}
static CallFunctionFn g_origCallFunction = nullptr;
int HookedCallFunction(napi_env env, napi_value recv, napi_value func, size_t argc, const napi_value* argv, napi_value* result) {
    if (argc <= 6 && argc >= 1 && argv != nullptr && g_api.typeOf != nullptr &&
        g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr && g_api.getValueStringUtf8 != nullptr) {
        bool interesting = false;
        char strbuf[360];
        size_t off = static_cast<size_t>(snprintf(strbuf, sizeof(strbuf), "argc=%zu", argc));
        for (size_t i = 0; i < argc && i < 6; ++i) {
            int32_t t = -1;
            if (argv[i] != nullptr) {
                g_api.typeOf(env, argv[i], &t);
            }
            if (t == 4 && off + 80 < sizeof(strbuf)) {
                char s[80];
                s[0] = 0;
                size_t n = 0;
                g_api.getValueStringUtf8(env, argv[i], s, sizeof(s) - 1, &n);
                off += static_cast<size_t>(snprintf(strbuf + off, sizeof(strbuf) - off, " s%zu=%.64s", i, s));
                if (strstr(s, "olpush") != nullptr || strstr(s, "MsgPush") != nullptr) {
                    interesting = true;
                }
            } else if (t == 6 && off + 60 < sizeof(strbuf)) {
                bool ib = false;
                g_api.isBuffer(env, argv[i], &ib);
                if (ib) {
                    void* d = nullptr;
                    size_t n = 0;
                    g_api.getBufferInfo(env, argv[i], &d, &n);
                    const unsigned char* bp = static_cast<const unsigned char*>(d);
                    off += static_cast<size_t>(snprintf(strbuf + off, sizeof(strbuf) - off, " b%zu=%zu:%02x%02x%02x%02x",
                                                        i, n,
                                                        n > 0 && bp ? bp[0] : 0, n > 1 && bp ? bp[1] : 0,
                                                        n > 2 && bp ? bp[2] : 0, n > 3 && bp ? bp[3] : 0));
                    if (strbuf[0] != 0 && (strncmp(strbuf, "argc=1", 6) != 0) && n > 16) {
                        interesting = true;
                    }
                }
            }
        }
        if (interesting) {
            LogLine("[callfn] %s", strbuf);
        } else if (argc >= 1 && argc <= 3 && argv[0] != nullptr) {
            int32_t t0 = -1;
            g_api.typeOf(env, argv[0], &t0);
            if (t0 == 6 && g_api.getNamedProperty != nullptr && g_api.getValueInt32 != nullptr) {
                napi_value lv = nullptr;
                if (g_api.getNamedProperty(env, argv[0], "length", &lv) == 0 && lv != nullptr) {
                    int32_t lt = -1;
                    g_api.typeOf(env, lv, &lt);
                    if (lt == 3) {
                        int32_t ln = -1;
                        g_api.getValueInt32(env, lv, &ln);
                        char fnName[64];
                        fnName[0] = 0;
                        if (g_api.getValueStringUtf8 != nullptr) {
                            napi_value fnv = nullptr;
                            if (g_api.getNamedProperty(env, func, "name", &fnv) == 0 && fnv != nullptr) {
                                size_t fnn = 0;
                                g_api.getValueStringUtf8(env, fnv, fnName, sizeof(fnName) - 1, &fnn);
                            }
                        }
                        LogLine("[callfn-arr] argc=%zu len=%d fn=%s", argc, ln, fnName);
                        if (ln > 0 && g_api.getElement != nullptr && g_api.getPropertyNames != nullptr &&
                            g_api.getProperty != nullptr && g_api.getArrayLength != nullptr) {
                            napi_value elem = nullptr;
                            g_api.getElement(env, argv[0], 0, &elem);
                            if (elem != nullptr) {
                                napi_value names = nullptr;
                                if (g_api.getPropertyNames(env, elem, &names) == 0 && names != nullptr) {
                                    uint32_t kn = 0;
                                    g_api.getArrayLength(env, names, &kn);
                                    char kb[520];
                                    size_t ko = 0;
                                    kb[0] = 0;
                                    for (uint32_t i = 0; i < kn && i < 30 && ko + 60 < sizeof(kb); ++i) {
                                        napi_value key = nullptr;
                                        g_api.getElement(env, names, i, &key);
                                        char ks[48];
                                        ks[0] = 0;
                                        size_t knum = 0;
                                        if (key != nullptr) {
                                            g_api.getValueStringUtf8(env, key, ks, sizeof(ks) - 1, &knum);
                                        }
                                        napi_value val = nullptr;
                                        if (key != nullptr) {
                                            g_api.getProperty(env, elem, key, &val);
                                        }
                                        int32_t vt = -1;
                                        if (val != nullptr) {
                                            g_api.typeOf(env, val, &vt);
                                        }
                                        if (vt == 4 && g_api.getValueStringUtf8 != nullptr) {
                                            char vs[48];
                                            vs[0] = 0;
                                            size_t vn = 0;
                                            g_api.getValueStringUtf8(env, val, vs, sizeof(vs) - 1, &vn);
                                            ko += static_cast<size_t>(snprintf(kb + ko, sizeof(kb) - ko, "%s=s:%.24s;", ks, vs));
                                        } else if (vt == 3 && g_api.getValueDoubleFn != nullptr) {
                                            double d = 0;
                                            g_api.getValueDoubleFn(env, val, &d);
                                            ko += static_cast<size_t>(snprintf(kb + ko, sizeof(kb) - ko, "%s=%lld;", ks, static_cast<long long>(d)));
                                        } else {
                                            ko += static_cast<size_t>(snprintf(kb + ko, sizeof(kb) - ko, "%s:t%d;", ks, vt));
                                        }
                                    }
                                    LogLine("[callfn-arr-el] %s", kb);
                                    napi_value msgIdProbe = nullptr;
                                    if (g_api.getNamedProperty != nullptr &&
                                        g_api.getNamedProperty(env, elem, "msgId", &msgIdProbe) == 0 &&
                                        msgIdProbe != nullptr) {
                                        int32_t mt = -1;
                                        if (g_api.typeOf != nullptr) {
                                            g_api.typeOf(env, msgIdProbe, &mt);
                                        }
                                        if (mt == 4) {
                                            LogObjectTree(env, elem, 0, 3);
                                        }
                                    }
                                    napi_value elemsProbe = nullptr;
                                    if (g_api.getNamedProperty != nullptr &&
                                        g_api.getNamedProperty(env, elem, "elements", &elemsProbe) == 0 &&
                                        elemsProbe != nullptr) {
                                        int32_t e2t = -1;
                                        if (g_api.typeOf != nullptr) {
                                            g_api.typeOf(env, elemsProbe, &e2t);
                                        }
                                        if (e2t == 6) {
                                            TryForwardIncomingMessage(env, elem);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return g_origCallFunction(env, recv, func, argc, argv, result);
}
struct SendBridgeRequest {
    uint32_t requestId;
    char cmd[256];
    std::string body;
};

void DeepEnumerate(napi_env env, uint32_t requestId, napi_value obj) {
    char buf[4096];
    size_t off = 0;
    buf[0] = 0;
    int32_t objType = -1;
    if (g_api.typeOf != nullptr && obj != nullptr) {
        g_api.typeOf(env, obj, &objType);
    }
    char selfDesc[400];
    selfDesc[0] = 0;
    size_t selfLen = 0;
    if (obj != nullptr && g_api.coerceToString != nullptr) {
        napi_value asStr = nullptr;
        if (g_api.coerceToString(env, obj, &asStr) == 0 && asStr != nullptr) {
            g_api.getValueStringUtf8(env, asStr, selfDesc, sizeof(selfDesc) - 1, &selfLen);
        }
    }
    LogLine("[bridge] session type=%d str=%.200s", objType, selfDesc);
    napi_value cur = obj;
    int depth = 0;
    while (cur != nullptr && depth < 4 && off + 200 < sizeof(buf)) {
        napi_value names = nullptr;
        const int namesRc = (g_api.getPropertyNames != nullptr) ? g_api.getPropertyNames(env, cur, &names) : -99;
        LogLine("[bridge] names rc=%d depth=%d", namesRc, depth);
        if (namesRc == 0 && names != nullptr) {
            uint32_t len = 0;
            g_api.getArrayLength(env, names, &len);
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off - 1, "[L%d(%u)", depth, len));
            for (uint32_t i = 0; i < len && off + 140 < sizeof(buf); ++i) {
                napi_value item = nullptr;
                g_api.getElement(env, names, i, &item);
                char nm[96];
                nm[0] = 0;
                size_t n = 0;
                if (item != nullptr) {
                    g_api.getValueStringUtf8(env, item, nm, sizeof(nm) - 1, &n);
                    off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off - 1, "%s,", nm));
                }
            }
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off - 1, "]"));
        }
        napi_value proto = nullptr;
        if (g_api.getNamedProperty(env, cur, "__proto__", &proto) != 0 || proto == nullptr) {
            break;
        }
        cur = proto;
        depth++;
    }
    LogLine("[bridge] deep enum: %s", buf);
    nexuslab_linux_hook_send_reply(requestId, 0, buf, static_cast<uint32_t>(off));
}

void DumpFunctionSource(napi_env env, uint32_t requestId, napi_value fn) {
    char buf[2048];
    buf[0] = 0;
    size_t off = 0;
    if (fn != nullptr && g_api.coerceToString != nullptr) {
        napi_value s = nullptr;
        if (g_api.coerceToString(env, fn, &s) == 0 && s != nullptr) {
            g_api.getValueStringUtf8(env, s, buf, sizeof(buf) - 1, &off);
        }
    }
    LogLine("[bridge] fn source: %s", buf);
    nexuslab_linux_hook_send_reply(requestId, 0, buf, static_cast<uint32_t>(off));
}

void ReplyWithObjectKeys(napi_env env, uint32_t requestId, napi_value obj) {
    char buf[2048];
    size_t off = 0;
    buf[0] = 0;
    if (obj != nullptr && g_api.getPropertyNames != nullptr) {
        napi_value names = nullptr;
        if (g_api.getPropertyNames(env, obj, &names) == 0 && names != nullptr) {
            uint32_t len = 0;
            g_api.getArrayLength(env, names, &len);
            for (uint32_t i = 0; i < len && off + 200 < sizeof(buf); ++i) {
                napi_value item = nullptr;
                g_api.getElement(env, names, i, &item);
                if (item == nullptr) {
                    continue;
                }
                char nm[120];
                nm[0] = 0;
                size_t n = 0;
                g_api.getValueStringUtf8(env, item, nm, sizeof(nm) - 1, &n);
                off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off - 1, "%s;", nm));
            }
        }
    }
    LogLine("[bridge] keys reqId=%u keys=%s", requestId, buf);
    nexuslab_linux_hook_send_reply(requestId, 0, buf, static_cast<uint32_t>(off));
}

void ReplyObjectDeep(napi_env env, uint32_t requestId, napi_value root) {
    static char buf[8192];
    size_t off = 0;
    buf[0] = 0;
    napi_value cur = root;
    for (int depth = 0; depth < 6 && cur != nullptr; ++depth) {
        napi_value names = nullptr;
        uint32_t len = 0;
        if (g_api.getPropertyNames == nullptr || g_api.getPropertyNames(env, cur, &names) != 0 || names == nullptr) {
            break;
        }
        g_api.getArrayLength(env, names, &len);
        off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "L%d(%u){", depth, len));
        for (uint32_t i = 0; i < len && off + 140 < sizeof(buf); ++i) {
            napi_value item = nullptr;
            napi_value val = nullptr;
            char nm[80];
            nm[0] = 0;
            size_t n = 0;
            g_api.getElement(env, names, i, &item);
            if (item == nullptr) {
                continue;
            }
            g_api.getValueStringUtf8(env, item, nm, sizeof(nm) - 1, &n);
            int32_t vt = -1;
            if (g_api.getProperty != nullptr && g_api.getProperty(env, cur, item, &val) == 0 && val != nullptr && g_api.typeOf != nullptr) {
                g_api.typeOf(env, val, &vt);
            }
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "%s=t%d;", nm, vt));
        }
        off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "}"));
        napi_value proto = nullptr;
        if (g_api.getNamedProperty == nullptr || g_api.getNamedProperty(env, cur, "__proto__", &proto) != 0 || proto == nullptr) {
            break;
        }
        int32_t pt = -1;
        if (g_api.typeOf != nullptr) {
            g_api.typeOf(env, proto, &pt);
        }
        if (pt != 6) {
            break;
        }
        cur = proto;
    }
    LogLine("[bridge] object deep reqId=%u body=%.3000s", requestId, buf);
    nexuslab_linux_hook_send_reply(requestId, 0, buf, static_cast<uint32_t>(off));
}

napi_value ArgsProbeCb(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8];
    void* data = nullptr;
    g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    char text[900];
    size_t off = 0;
    text[0] = 0;
    off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, "cbcalled argc=%zu|", argc));
    for (size_t i = 0; i < argc && i < 6; ++i) {
        int32_t t = -1;
        if (g_api.typeOf != nullptr && argv[i] != nullptr) {
            g_api.typeOf(env, argv[i], &t);
        }
        if (t == 4 && g_api.getValueStringUtf8 != nullptr) {
            char s[120];
            s[0] = 0;
            size_t n = 0;
            g_api.getValueStringUtf8(env, argv[i], s, sizeof(s) - 1, &n);
            off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, " [%zu]str=%.60s", i, s));
        } else if (t == 6 && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr) {
            bool ib = false;
            g_api.isBuffer(env, argv[i], &ib);
            if (ib) {
                void* bd = nullptr;
                size_t bl = 0;
                if (g_api.getBufferInfo(env, argv[i], &bd, &bl) == 0 && bd != nullptr) {
                    const unsigned char* bb = static_cast<const unsigned char*>(bd);
                    off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, " [%zu]buf=%zu hex=", i, bl));
                    for (size_t k = 0; k < bl && k < 32 && off + 4 < sizeof(text); ++k) {
                        off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, "%02x", bb[k]));
                    }
                }
            } else {
                off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, " [%zu]obj", i));
            }
        } else if (t == 3 && g_api.getValueInt32 != nullptr) {
            int32_t iv = 0;
            g_api.getValueInt32(env, argv[i], &iv);
            off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, " [%zu]num=%d", i, iv));
        } else {
            off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, " [%zu]t%d", i, t));
        }
    }
    LogLine("[cb] %s", text);
    return nullptr;
}

void ReplyJsKeyDump(napi_env env, uint32_t requestId, napi_value target) {
    static char buf[8192];
    size_t off = 0;
    buf[0] = 0;
    napi_value global = nullptr;
    if (target == nullptr || g_api.getGlobal == nullptr || g_api.getGlobal(env, &global) != 0 || global == nullptr) {
        const char* m = "no global";
        nexuslab_linux_hook_send_reply(requestId, -1, m, static_cast<uint32_t>(strlen(m)));
        return;
    }
    napi_value objectCtor = nullptr;
    napi_value ownFn = nullptr;
    napi_value protoFn = nullptr;
    if (g_api.getNamedProperty(env, global, "Object", &objectCtor) != 0 || objectCtor == nullptr ||
        g_api.getNamedProperty(env, objectCtor, "getOwnPropertyNames", &ownFn) != 0 || ownFn == nullptr ||
        g_api.getNamedProperty(env, objectCtor, "getPrototypeOf", &protoFn) != 0 || protoFn == nullptr) {
        const char* m = "no Object helpers";
        nexuslab_linux_hook_send_reply(requestId, -1, m, static_cast<uint32_t>(strlen(m)));
        return;
    }
    napi_value cur = target;
    for (int depth = 0; depth < 5 && cur != nullptr; ++depth) {
        napi_value argv[1];
        argv[0] = cur;
        napi_value names = nullptr;
        if (g_api.callFunction(env, objectCtor, ownFn, 1, argv, &names) != 0 || names == nullptr) {
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "L%d(callfail)", depth));
            break;
        }
        uint32_t len = 0;
        g_api.getArrayLength(env, names, &len);
        off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "L%d(%u){", depth, len));
        for (uint32_t i = 0; i < len && off + 140 < sizeof(buf); ++i) {
            napi_value item = nullptr;
            napi_value val = nullptr;
            char nm[80];
            nm[0] = 0;
            size_t n = 0;
            g_api.getElement(env, names, i, &item);
            if (item == nullptr) {
                continue;
            }
            g_api.getValueStringUtf8(env, item, nm, sizeof(nm) - 1, &n);
            int32_t vt = -1;
            if (g_api.getProperty != nullptr && g_api.getProperty(env, cur, item, &val) == 0 && val != nullptr && g_api.typeOf != nullptr) {
                g_api.typeOf(env, val, &vt);
            }
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "%s=t%d;", nm, vt));
        }
        off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off, "}"));
        napi_value protoArgv[1];
        protoArgv[0] = cur;
        napi_value proto = nullptr;
        if (g_api.callFunction(env, objectCtor, protoFn, 1, protoArgv, &proto) != 0 || proto == nullptr) {
            break;
        }
        int32_t pt = -1;
        if (g_api.typeOf != nullptr) {
            g_api.typeOf(env, proto, &pt);
        }
        if (pt != 6) {
            break;
        }
        cur = proto;
    }
    LogLine("[bridge] js keys reqId=%u body=%.3000s", requestId, buf);
    nexuslab_linux_hook_send_reply(requestId, 0, buf, static_cast<uint32_t>(off));
}

struct PendingPromise {
    uint32_t requestId;
    char method[64];
};
PendingPromise g_pendingPromises[8];
std::atomic<int> g_pendingPromiseCount{0};

napi_value PromiseResolveCb(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    void* data = nullptr;
    g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    PendingPromise* p = static_cast<PendingPromise*>(data);
    const char* method = (p != nullptr) ? p->method : "?";
    const uint32_t requestId = (p != nullptr) ? p->requestId : 0;
    napi_value value = argc > 0 ? argv[0] : nullptr;
    char text[900];
    size_t off = 0;
    text[0] = 0;
    int32_t vt = -1;
    if (value != nullptr && g_api.typeOf != nullptr) {
        g_api.typeOf(env, value, &vt);
    }
    if (value != nullptr && vt == 6 && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr) {
        bool isBuf = false;
        if (g_api.isBuffer(env, value, &isBuf) == 0 && isBuf) {
            void* bd = nullptr;
            size_t bl = 0;
            if (g_api.getBufferInfo(env, value, &bd, &bl) == 0 && bd != nullptr) {
                const unsigned char* bb = static_cast<const unsigned char*>(bd);
                off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, "resolved=%s type=%d buffer=%zu hex=", method, vt, bl));
                for (size_t i = 0; i < bl && i < 300 && off + 4 < sizeof(text); ++i) {
                    off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, "%02x", bb[i]));
                }
            }
        }
    }
    if (off == 0 && value != nullptr && vt == 6) {
        char dump[1100];
        dump[0] = 0;
        size_t d = 0;
        napi_value names = nullptr;
        uint32_t keys = 0;
        if (g_api.getPropertyNames != nullptr && g_api.getPropertyNames(env, value, &names) == 0 && names != nullptr) {
            g_api.getArrayLength(env, names, &keys);
        }
        d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, "keys=%u{", keys));
        for (uint32_t k = 0; k < keys && k < 12 && d + 180 < sizeof(dump); ++k) {
            napi_value item = nullptr;
            g_api.getElement(env, names, k, &item);
            if (item == nullptr) {
                continue;
            }
            char kn[64];
            kn[0] = 0;
            size_t knl = 0;
            g_api.getValueStringUtf8(env, item, kn, sizeof(kn) - 1, &knl);
            napi_value val = nullptr;
            int32_t sv = -1;
            if (g_api.getProperty != nullptr && g_api.getProperty(env, value, item, &val) == 0 && val != nullptr) {
                g_api.typeOf(env, val, &sv);
                d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, "%s=t%d", kn, sv));
                if (sv == 6 && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr) {
                    bool ib = false;
                    if (g_api.isBuffer(env, val, &ib) == 0 && ib) {
                        void* bd = nullptr;
                        size_t bl = 0;
                        if (g_api.getBufferInfo(env, val, &bd, &bl) == 0 && bd != nullptr) {
                            const unsigned char* bb = static_cast<const unsigned char*>(bd);
                            d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, " buf=%zu hex=", bl));
                            for (size_t i = 0; i < bl && i < 40 && d + 4 < sizeof(dump); ++i) {
                                d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, "%02x", bb[i]));
                            }
                        }
                    }
                } else if (sv == 4 && g_api.getValueStringUtf8 != nullptr) {
                    char sv2[80];
                    sv2[0] = 0;
                    size_t sl = 0;
                    g_api.getValueStringUtf8(env, val, sv2, sizeof(sv2) - 1, &sl);
                    d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, "=\"%s\"", sv2));
                } else if (sv == 3 && g_api.getValueInt32 != nullptr) {
                    int32_t iv = 0;
                    if (g_api.getValueInt32(env, val, &iv) == 0) {
                        d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, "=%d", iv));
                    }
                }
            }
            d += static_cast<size_t>(snprintf(dump + d, sizeof(dump) - d, ";"));
        }
        snprintf(dump + d, sizeof(dump) - d, "}");
        off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, "resolved=%s type=%d %s", method, vt, dump));
    }
    if (off == 0) {
        char dump[600];
        dump[0] = 0;
        if (value != nullptr && g_api.coerceToString != nullptr) {
            napi_value s = nullptr;
            if (g_api.coerceToString(env, value, &s) == 0 && s != nullptr && g_api.getValueStringUtf8 != nullptr) {
                size_t n = 0;
                g_api.getValueStringUtf8(env, s, dump, sizeof(dump) - 1, &n);
            }
        }
        off += static_cast<size_t>(snprintf(text + off, sizeof(text) - off, "resolved=%s type=%d str=%.200s", method, vt, dump));
    }
    LogLine("[promise] %s", text);
    nexuslab_linux_hook_send_reply(requestId, 0, text, static_cast<uint32_t>(off));
    return nullptr;
}

napi_value PromiseRejectCb(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    void* data = nullptr;
    g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    PendingPromise* p = static_cast<PendingPromise*>(data);
    const char* method = (p != nullptr) ? p->method : "?";
    const uint32_t requestId = (p != nullptr) ? p->requestId : 0;
    char text[600];
    size_t off = 0;
    text[0] = 0;
    char dump[400];
    dump[0] = 0;
    if (argc > 0 && argv[0] != nullptr && g_api.coerceToString != nullptr) {
        napi_value s = nullptr;
        if (g_api.coerceToString(env, argv[0], &s) == 0 && s != nullptr && g_api.getValueStringUtf8 != nullptr) {
            size_t n = 0;
            g_api.getValueStringUtf8(env, s, dump, sizeof(dump) - 1, &n);
        }
    }
    off += static_cast<size_t>(snprintf(text, sizeof(text), "rejected=%s reason=%.300s", method, dump));
    LogLine("[promise] %s", text);
    nexuslab_linux_hook_send_reply(requestId, -11, text, static_cast<uint32_t>(off));
    return nullptr;
}

void ReplyWithException(napi_env env, uint32_t requestId) {
    char text[1024];
    text[0] = 0;
    size_t len = 0;
    if (g_api.getLastException != nullptr) {
        napi_value exc = nullptr;
        if (g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
            napi_value asString = nullptr;
            if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &asString) == 0 && asString != nullptr) {
                g_api.getValueStringUtf8(env, asString, text, sizeof(text) - 1, &len);
            }
        }
    }
    LogLine("[bridge] js exception reqId=%u text=%s", requestId, text);
    nexuslab_linux_hook_send_reply(requestId, -6, text, static_cast<uint32_t>(len));
}

void ReplyWithValue(napi_env env, uint32_t requestId, napi_value value, int32_t status) {
    if (value != nullptr && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr) {
        bool isBuf = false;
        if (g_api.isBuffer(env, value, &isBuf) == 0 && isBuf) {
            void* data = nullptr;
            size_t size = 0;
            if (g_api.getBufferInfo(env, value, &data, &size) == 0 && data != nullptr) {
                LogLine("[bridge] reply reqId=%u status=%d buffer=%zu", requestId, status, size);
                nexuslab_linux_hook_send_reply(requestId, status, static_cast<const char*>(data), static_cast<uint32_t>(size));
                return;
            }
        }
    }
    char buf[1024];
    buf[0] = 0;
    size_t len = 0;
    int32_t vtype = -1;
    if (value != nullptr && g_api.typeOf != nullptr) {
        g_api.typeOf(env, value, &vtype);
    }
    if (vtype == 6 && value != nullptr && g_api.getPropertyNames != nullptr && g_api.getArrayLength != nullptr) {
        napi_value names = nullptr;
        uint32_t keys = 0;
        if (g_api.getPropertyNames(env, value, &names) == 0 && names != nullptr) {
            g_api.getArrayLength(env, names, &keys);
        }
        int written = snprintf(buf, sizeof(buf), "{object keys=%u:", keys);
        if (written > 0) {
            len = static_cast<size_t>(written);
        }
        for (uint32_t k = 0; k < keys && len + 90 < sizeof(buf); ++k) {
            napi_value nm = nullptr;
            napi_value val = nullptr;
            char key[48];
            key[0] = 0;
            size_t kn = 0;
            if (g_api.getElement != nullptr) {
                g_api.getElement(env, names, k, &nm);
            }
            if (nm != nullptr && g_api.getValueStringUtf8 != nullptr) {
                g_api.getValueStringUtf8(env, nm, key, sizeof(key) - 1, &kn);
            }
            int32_t vt = -1;
            if (nm != nullptr && g_api.getProperty != nullptr) {
                g_api.getProperty(env, value, nm, &val);
            }
            if (val != nullptr && g_api.typeOf != nullptr) {
                g_api.typeOf(env, val, &vt);
            }
            const int wrote = snprintf(buf + len, sizeof(buf) - len, "%s=t%d;", key, vt);
            if (wrote > 0) {
                len += static_cast<size_t>(wrote);
            }
        }
        if (len + 2 < sizeof(buf)) {
            buf[len++] = '}';
            buf[len] = 0;
        }
    } else if (value != nullptr && g_api.coerceToString != nullptr) {
        napi_value asStr = nullptr;
        if (g_api.coerceToString(env, value, &asStr) == 0 && asStr != nullptr && g_api.getValueStringUtf8 != nullptr) {
            g_api.getValueStringUtf8(env, asStr, buf, sizeof(buf) - 1, &len);
        }
    }
    LogLine("[bridge] reply reqId=%u status=%d type=%d body=%.300s", requestId, status, vtype, buf);
    nexuslab_linux_hook_send_reply(requestId, status, buf, static_cast<uint32_t>(len));
}

napi_value PromiseThenHandler(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    void* data = nullptr;
    g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    const uint32_t requestId = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(data));
    napi_value value = argc > 0 ? argv[0] : nullptr;
    if (value != nullptr && g_api.typeOf != nullptr && g_api.getNamedProperty != nullptr) {
        int32_t vt = -1;
        g_api.typeOf(env, value, &vt);
        if (vt == 6) {
            napi_value resultVal = nullptr;
            napi_value rspVal = nullptr;
            napi_value errVal = nullptr;
            int resultCode = 0;
            if (g_api.getNamedProperty(env, value, "result", &resultVal) == 0 && resultVal != nullptr &&
                g_api.getValueInt32 != nullptr) {
                g_api.getValueInt32(env, resultVal, &resultCode);
                if (g_api.getNamedProperty(env, value, "rsp", &rspVal) == 0 && rspVal != nullptr) {
                    int32_t st = -1;
                    g_api.typeOf(env, rspVal, &st);
                    if (st == 4 && g_api.getValueStringLatin1 != nullptr) {
                        int cacheCmp = 0;
                        for (int ci = 0; ci < kRawCacheSlots; ++ci) {
                            RawStringCache& ce = g_rawCache[ci];
                            if (ce.data == nullptr || g_origCreateStringUtf8 == nullptr ||
                                g_api.strictEquals == nullptr) {
                                continue;
                            }
                            napi_value rebuilt = nullptr;
                            if (g_origCreateStringUtf8(env, ce.data, ce.len, &rebuilt) != 0 || rebuilt == nullptr) {
                                continue;
                            }
                            bool same = false;
                            cacheCmp++;
                            if (g_api.strictEquals(env, rebuilt, rspVal, &same) == 0 && same) {
                                LogLine("[bridge] sso raw cache hit len=%zu", ce.len);
                                nexuslab_linux_hook_send_reply(requestId, resultCode, ce.data, static_cast<uint32_t>(ce.len));
                                return nullptr;
                            }
                        }
                        {
                            static std::atomic<int> s_diag{0};
                            if (s_diag.fetch_add(1) < 8) {
                                LogLine("[cache] cmp=%d strict=%s", cacheCmp,
                                        g_api.strictEquals != nullptr ? "yes" : "no");
                            }
                        }
                        size_t need = 0;
                        g_api.getValueStringLatin1(env, rspVal, nullptr, 0, &need);
                        std::vector<char> bytes(need + 1);
                        size_t copied = 0;
                        if (need > 0) {
                            g_api.getValueStringLatin1(env, rspVal, bytes.data(), need, &copied);
                        }
                        char head[40];
                        head[0] = 0;
                        size_t ho = 0;
                        for (size_t i = 0; i < copied && i < 16; ++i) {
                            ho += static_cast<size_t>(snprintf(head + ho, sizeof(head) - ho, "%02x", static_cast<unsigned char>(bytes[i])));
                        }
                        char u8head[40];
                        u8head[0] = 0;
                        size_t u8ho = 0;
                        size_t u8need = 0;
                        if (g_api.getValueStringUtf8 != nullptr) {
                            g_api.getValueStringUtf8(env, rspVal, nullptr, 0, &u8need);
                            std::vector<char> u8(u8need + 1);
                            size_t u8copied = 0;
                            if (u8need > 0) {
                                g_api.getValueStringUtf8(env, rspVal, u8.data(), u8need, &u8copied);
                            }
                            for (size_t i = 0; i < u8copied && i < 16; ++i) {
                                u8ho += static_cast<size_t>(snprintf(u8head + u8ho, sizeof(u8head) - u8ho, "%02x", static_cast<unsigned char>(u8[i])));
                            }
                        }
                        LogLine("[bridge] sso reply code=%d rspLen=%zu hex=%.32s u8len=%zu u8hex=%.32s",
                                resultCode, copied, head, u8need, u8head);
                        nexuslab_linux_hook_send_reply(requestId, resultCode, bytes.data(), static_cast<uint32_t>(copied));
                        return nullptr;
                    }
                }
                if (g_api.getNamedProperty(env, value, "errMsg", &errVal) == 0 && errVal != nullptr &&
                    g_api.coerceToString != nullptr && g_api.getValueStringUtf8 != nullptr) {
                    napi_value s = nullptr;
                    if (g_api.coerceToString(env, errVal, &s) == 0 && s != nullptr) {
                        char msg[512];
                        msg[0] = 0;
                        size_t n = 0;
                        g_api.getValueStringUtf8(env, s, msg, sizeof(msg) - 1, &n);
                        LogLine("[bridge] sso error code=%d errMsg=%s", resultCode, msg);
                        nexuslab_linux_hook_send_reply(requestId, resultCode, msg, static_cast<uint32_t>(n));
                        return nullptr;
                    }
                }
                LogLine("[bridge] sso reply code=%d no rsp field", resultCode);
                nexuslab_linux_hook_send_reply(requestId, resultCode, "", 0);
                return nullptr;
            }
        }
    }
    ReplyWithValue(env, requestId, value, 0);
    return nullptr;
}
std::atomic<napi_threadsafe_function> g_sendTsfn{nullptr};
constexpr int kMaxCaptureSlots = 512;

struct CaptureSlot {
    napi_callback original;
    void* userData;
    const char* batchFirst;
    size_t index;
    std::atomic<int> calls;
    char name[96];
};

CaptureSlot g_captureTable[kMaxCaptureSlots];
std::atomic<int> g_captureSlots{0};


static uintptr_t g_wrapperBase = 0;

static int FindWrapperModule(struct dl_phdr_info* info, size_t, void* data) {
    const char** out = static_cast<const char**>(data);
    if (info->dlpi_name != nullptr && strstr(info->dlpi_name, "wrapper.node") != nullptr) {
        *out = info->dlpi_name;
        g_wrapperBase = static_cast<uintptr_t>(info->dlpi_addr);
        return 1;
    }
    return 0;
}

static const char* LocateWrapperPath() {
    static const char* found = nullptr;
    if (found == nullptr) {
        dl_iterate_phdr(FindWrapperModule, &found);
    }
    return found;
}

struct WrapperSeg { uintptr_t start; size_t size; bool executable; };
static WrapperSeg g_wrapSegs[8];
static int g_wrapSegCount = 0;
static uintptr_t g_wrapperDynAddr = 0;
static int CollectWrapperSegsCb(struct dl_phdr_info* info, size_t, void*) {
    if (info->dlpi_name != nullptr && strstr(info->dlpi_name, "wrapper.node") != nullptr) {
        g_wrapperBase = static_cast<uintptr_t>(info->dlpi_addr);
        g_wrapSegCount = 0;
        g_wrapperDynAddr = 0;
        for (int i = 0; i < info->dlpi_phnum && g_wrapSegCount < 8; ++i) {
            const Elf64_Phdr& ph = info->dlpi_phdr[i];
            if (ph.p_type == PT_DYNAMIC) {
                g_wrapperDynAddr = static_cast<uintptr_t>(info->dlpi_addr) + static_cast<uintptr_t>(ph.p_vaddr);
                continue;
            }
            if (ph.p_type != PT_LOAD) continue;
            if ((ph.p_flags & PF_R) == 0) continue;
            WrapperSeg& s = g_wrapSegs[g_wrapSegCount];
            s.start = static_cast<uintptr_t>(info->dlpi_addr) + static_cast<uintptr_t>(ph.p_vaddr);
            s.size = static_cast<size_t>(ph.p_memsz);
            s.executable = (ph.p_flags & PF_X) != 0;
            g_wrapSegCount++;
        }
        return 1;
    }
    return 0;
}
static bool WrapperExecRange(uintptr_t addr, size_t len);
static uintptr_t FindGotSlotForSymbol(const char* wantName) {
    if (g_wrapperDynAddr == 0) return 0;
    const Elf64_Dyn* dyn = reinterpret_cast<const Elf64_Dyn*>(g_wrapperDynAddr);
    uintptr_t jmprel = 0;
    size_t pltrelsz = 0;
    uintptr_t symtab = 0;
    uintptr_t strtab = 0;
    size_t syment = sizeof(Elf64_Sym);
    for (int i = 0; i < 96; ++i) {
        if (dyn[i].d_tag == DT_NULL) break;
        if (dyn[i].d_tag == DT_JMPREL) jmprel = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
        else if (dyn[i].d_tag == DT_PLTRELSZ) pltrelsz = static_cast<size_t>(dyn[i].d_un.d_val);
        else if (dyn[i].d_tag == DT_SYMTAB) symtab = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
        else if (dyn[i].d_tag == DT_STRTAB) strtab = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
        else if (dyn[i].d_tag == DT_SYMENT) syment = static_cast<size_t>(dyn[i].d_un.d_val);
    }
    if (jmprel == 0 || symtab == 0 || strtab == 0 || syment == 0) return 0;
    for (size_t off = 0; off + sizeof(Elf64_Rela) <= pltrelsz; off += sizeof(Elf64_Rela)) {
        const Elf64_Rela* r = reinterpret_cast<const Elf64_Rela*>(jmprel + off);
        if ((r->r_info & 0xffffffffu) != 7) continue;
        const Elf64_Sym* s = reinterpret_cast<const Elf64_Sym*>(symtab + (r->r_info >> 32) * syment);
        const char* name = reinterpret_cast<const char*>(strtab + s->st_name);
        if (strcmp(name, wantName) == 0) {
            return static_cast<uintptr_t>(g_wrapperBase + r->r_offset);
        }
    }
    return 0;
}
static uintptr_t g_coerceGotSlot = 0;
static bool CallTargetIsSymbol(uintptr_t tgt, uintptr_t realAddr) {
    if (tgt == realAddr) return true;
    if (!WrapperExecRange(tgt, 8)) return false;
    const unsigned char* p = reinterpret_cast<const unsigned char*>(tgt);
    uintptr_t base = tgt;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) {
        base = tgt + 4;
        p += 4;
    }
    if (p[0] == 0xFF && p[1] == 0x25) {
        int32_t d = 0;
        memcpy(&d, p + 2, 4);
        const uintptr_t slot = base + 6 + static_cast<uintptr_t>(static_cast<int64_t>(d));
        if (g_coerceGotSlot != 0 && slot == g_coerceGotSlot) return true;
    }
    return false;
}
static bool WrapperExecRange(uintptr_t addr, size_t len) {
    for (int i = 0; i < g_wrapSegCount; ++i) {
        const WrapperSeg& s = g_wrapSegs[i];
        if (!s.executable) continue;
        if (addr >= s.start && addr + len <= s.start + s.size) return true;
    }
    return false;
}
static bool WrapperReadableRange(uintptr_t addr, size_t len) {
    for (int i = 0; i < g_wrapSegCount; ++i) {
        const WrapperSeg& s = g_wrapSegs[i];
        if (s.executable) continue;
        if (addr >= s.start && addr + len <= s.start + s.size) return true;
    }
    return false;
}
static uintptr_t FindWrapperString(const char* needle) {
    const size_t n = strlen(needle);
    for (int i = 0; i < g_wrapSegCount; ++i) {
        const WrapperSeg& s = g_wrapSegs[i];
        if (s.executable || s.size <= n) continue;
        const unsigned char* p = reinterpret_cast<const unsigned char*>(s.start);
        for (size_t j = 0; j + n < s.size; ++j) {
            if (p[j] == static_cast<unsigned char>(needle[0]) && memcmp(p + j, needle, n) == 0) {
                return s.start + j;
            }
        }
    }
    return 0;
}
static bool CodeCallsTarget(uintptr_t func, uintptr_t callee, size_t scanLen) {
    const unsigned char* c = reinterpret_cast<const unsigned char*>(func);
    for (size_t i = 0; i + 5 <= scanLen; ++i) {
        if (c[i] == 0xE8) {
            int32_t d = 0;
            memcpy(&d, c + i + 1, 4);
            const uintptr_t tgt = static_cast<uintptr_t>(static_cast<int64_t>(func + i + 5) + d);
            if (CallTargetIsSymbol(tgt, callee)) return true;
        }
    }
    return false;
}
static void BuildCrStringFromBytes(void* out, const unsigned char* data, size_t len) {
    unsigned char* s = static_cast<unsigned char*>(out);
    if (len < 23) {
        memset(s, 0, 24);
        s[0] = static_cast<unsigned char>(len << 1);
        if (len > 0 && data != nullptr) memcpy(s + 1, data, len);
        return;
    }
    const size_t cap = (len + 16) & ~static_cast<size_t>(15);
    unsigned char* p = static_cast<unsigned char*>(malloc(cap));
    if (p == nullptr) {
        memset(s, 0, 24);
        return;
    }
    memcpy(p, data, len);
    p[len] = 0;
    *reinterpret_cast<size_t*>(s + 0) = cap | 1;
    *reinterpret_cast<size_t*>(s + 8) = len;
    *reinterpret_cast<void**>(s + 16) = p;
}
typedef void* (*ValueToStdStringFn)(void* out, napi_env env, napi_value value);
static ValueToStdStringFn g_origValueToStdString = nullptr;
static std::atomic<int> g_convHits{0};
static void* HookedValueToStdString(void* out, napi_env env, napi_value value) {
    if (g_origValueToStdString == nullptr) return out;
    if (out != nullptr && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr) {
        bool isBuf = false;
        if (g_api.isBuffer(env, value, &isBuf) == 0 && isBuf) {
            void* d = nullptr;
            size_t n = 0;
            if (g_api.getBufferInfo(env, value, &d, &n) == 0 && (d != nullptr || n == 0)) {
                BuildCrStringFromBytes(out, static_cast<const unsigned char*>(d), n);
                if (g_convHits.fetch_add(1) < 8) {
                    LogLine("[conv] buffer->raw string len=%zu", n);
                }
                return out;
            }
        }
    }
    return g_origValueToStdString(out, env, value);
}
typedef int (*CreateStringLatin1Fn)(napi_env, const char*, size_t, napi_value*);
typedef int (*GetValueStringLatin1Fn)(napi_env, napi_value, char*, size_t, size_t*);
static CreateStringLatin1Fn g_createStringLatin1 = nullptr;
static GetValueStringLatin1Fn g_getValueStringLatin1 = nullptr;
static CoerceToStringFn g_origCoerceToString = nullptr;
static GetValueStringUtf8Fn g_origGetValueStringUtf8 = nullptr;
static thread_local napi_value g_latin1StringValue = nullptr;
static int HookedCoerceToString(napi_env env, napi_value value, napi_value* result) {
    if (value != nullptr && result != nullptr && g_api.isBuffer != nullptr && g_api.getBufferInfo != nullptr &&
        g_createStringLatin1 != nullptr) {
        bool isBuf = false;
        if (g_api.isBuffer(env, value, &isBuf) == 0 && isBuf) {
            void* data = nullptr;
            size_t len = 0;
            if (g_api.getBufferInfo(env, value, &data, &len) == 0) {
                napi_value str = nullptr;
                const char* bytes = (len > 0 && data != nullptr) ? static_cast<const char*>(data) : "";
                if (g_createStringLatin1(env, bytes, len, &str) == 0 && str != nullptr) {
                    *result = str;
                    g_latin1StringValue = str;
                    static std::atomic<int> s_coerceLog{0};
                    if (s_coerceLog.fetch_add(1) < 8) {
                        LogLine("[got] coerce buffer->latin1 len=%zu", len);
                    }
                    return 0;
                }
            }
        }
    }
    if (g_origCoerceToString == nullptr) {
        return 1;
    }
    return g_origCoerceToString(env, value, result);
}
static int HookedGetValueStringUtf8(napi_env env, napi_value value, char* buf, size_t bufsize, size_t* result) {
    if (value != nullptr && value == g_latin1StringValue && g_getValueStringLatin1 != nullptr) {
        return g_getValueStringLatin1(env, value, buf, bufsize, result);
    }
    if (g_origGetValueStringUtf8 == nullptr) {
        return 1;
    }
    return g_origGetValueStringUtf8(env, value, buf, bufsize, result);
}
static std::atomic<bool> g_convBusy{false};
struct ConvBusyGuard {
    bool held = false;
    ~ConvBusyGuard() {
        if (held) {
            g_convBusy.store(false);
        }
    }
};
static void TryInstallBufferConversionHook() {
    if (g_origValueToStdString != nullptr || g_api.coerceToString == nullptr) return;
    bool expected = false;
    if (!g_convBusy.compare_exchange_strong(expected, true)) return;
    ConvBusyGuard convGuard;
    convGuard.held = true;
    g_wrapSegCount = 0;
    dl_iterate_phdr(CollectWrapperSegsCb, nullptr);
    if (g_wrapSegCount == 0) {
        LogLine("[conv] wrapper segments not found");
        return;
    }
    const uintptr_t coerceAddr = reinterpret_cast<uintptr_t>(g_api.coerceToString);
    static const char kNeedle[] = "sendSsoCmdReqByContend";
    const size_t needleLen = sizeof(kNeedle) - 1;
    LogLine("[conv] base=%p segs=%d", reinterpret_cast<void*>(g_wrapperBase), g_wrapSegCount);
    g_coerceGotSlot = FindGotSlotForSymbol("napi_coerce_to_string");
    LogLine("[conv] coerce got slot=%p", reinterpret_cast<void*>(g_coerceGotSlot));
    uintptr_t found = 0;
    for (int si = 0; si < g_wrapSegCount && found == 0; ++si) {
        const WrapperSeg& s = g_wrapSegs[si];
        if (!s.executable) continue;
        const unsigned char* c = reinterpret_cast<const unsigned char*>(s.start);
        for (size_t i = 0; i + 7 <= s.size && found == 0; ++i) {
            if (c[i] != 0x48 && c[i] != 0x4c) continue;
            if (c[i + 1] != 0x8d && c[i + 1] != 0x8b) continue;
            if ((c[i + 2] & 0xC7) != 0x05) continue;
            int32_t d = 0;
            memcpy(&d, c + i + 3, 4);
            const uintptr_t refSite = s.start + i;
            const uintptr_t strAddr = static_cast<uintptr_t>(static_cast<int64_t>(refSite + 7) + d);
            if (!WrapperReadableRange(strAddr, needleLen)) continue;
            if (memcmp(reinterpret_cast<const void*>(strAddr), kNeedle, needleLen) != 0) continue;
            LogLine("[conv] ref at %p -> string %p", reinterpret_cast<void*>(refSite), reinterpret_cast<void*>(strAddr));
            const size_t back = i > 0x400 ? i - 0x400 : 0;
            const size_t fwd = (i + 0x400 < s.size) ? i + 0x400 : s.size - 5;
            for (size_t k = back; k + 5 <= fwd && found == 0; ++k) {
                if (c[k] != 0xE8) continue;
                int32_t cd = 0;
                memcpy(&cd, c + k + 1, 4);
                const uintptr_t tgt = static_cast<uintptr_t>(static_cast<int64_t>(s.start + k + 5) + cd);
                if (!WrapperExecRange(tgt, 0x500)) continue;
                if (CodeCallsTarget(tgt, coerceAddr, 0x400)) {
                    found = tgt;
                    break;
                }
            }
        }
    }
    if (found == 0) {
        LogLine("[conv] converter not located");
        return;
    }
    void* trampoline = nullptr;
    if (nexuslab_inline::Install(reinterpret_cast<void*>(found), reinterpret_cast<void*>(&HookedValueToStdString), &trampoline)) {
        g_origValueToStdString = reinterpret_cast<ValueToStdStringFn>(trampoline);
        LogLine("[conv] hooked value->stdstring converter at %p", reinterpret_cast<void*>(found));
    } else {
        LogLine("[conv] inline hook on converter failed");
    }
}
static const char* kCreateNTSym = "_ZN2nt7wrapper15INTSessionShell20CreateNTSessionShellERKNSt2Cr12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEE";
static const char* kCreateGProSym = "_ZN2nt7wrapper17IGProSessionShell22CreateGProSessionShellERKNSt2Cr12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEE";
static const char* kSendPacketSym = "_ZN3MSF6MSFSDK10sendPacketENSt2Cr10unique_ptrINS_10MSFRequestENS1_14default_deleteIS3_EEEE";
static void* g_fnCreateNT = nullptr;
static void* g_fnCreateGPro = nullptr;
static void* g_fnSendPacket = nullptr;


struct CrShortString {
    union {
        struct { unsigned char size; char data[23]; } s;
        struct { void* p; size_t n; size_t c; } l;
    };
};

static void InitCrString(CrShortString& cs, const char* text) {
    const size_t n = strlen(text);
    if (n > 22) {
        cs.l.p = const_cast<char*>(text);
        cs.l.n = n;
        cs.l.c = n | 1;
    } else {
        cs.s.size = static_cast<unsigned char>(n << 1);
        memcpy(cs.s.data, text, n);
    }
}

napi_ref_t g_exportsRef = nullptr;

struct NamedExport {
    char name[128];
    void* fn;
    void* owner;
};
NamedExport g_namedExports[2048];
std::atomic<int> g_namedCount{0};
SetNamedPropertyFn g_origSetNamedProperty = nullptr;
napi_ref_t g_ssoOwnerRef = nullptr;
napi_ref_t g_ssoFnRef = nullptr;
napi_ref_t g_sessionRef = nullptr;
napi_ref_t g_msgRef = nullptr;
napi_ref_t g_svcRef = nullptr;
struct SsoPair { napi_ref_t ownerRef; napi_ref_t fnRef; };
SsoPair g_ssoPairs[8] = {};
std::atomic<int> g_ssoPairCount{0};
std::atomic<int> g_ssoValueType{-1};


std::atomic<int> g_ssoLiveCalls{0};
char g_ssoLastArgs[1024];

napi_value SsoLiveProxy(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8];
    void* data = nullptr;
    g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    const int seq = g_ssoLiveCalls.fetch_add(1);
    if (seq < 20) {
        size_t off = 0;
        g_ssoLastArgs[0] = 0;
        off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "argc=%zu|", argc));
        for (size_t i = 0; i < argc && i < 6; ++i) {
            int32_t t = -1;
            g_api.typeOf(env, argv[i], &t);
            if (t == 4) {
                char s[200];
                s[0] = 0;
                size_t n = 0;
                g_api.getValueStringUtf8(env, argv[i], s, sizeof(s) - 1, &n);
                off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "[%zu]str=%.120s|", i, s));
            } else if (t == 3) {
                double d = 0;
                g_api.getValueDoubleFn(env, argv[i], &d);
                off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "[%zu]num=%f|", i, d));
            } else if (t == 5) {
                bool isArr = false;
                if (g_api.isArray != nullptr) {
                    g_api.isArray(env, argv[i], &isArr);
                }
                size_t bl = 0;
                void* bd = nullptr;
                bool isBuf = false;
                if (g_api.isBuffer != nullptr) {
                    g_api.isBuffer(env, argv[i], &isBuf);
                }
                if (isBuf && g_api.getBufferInfo != nullptr) {
                    g_api.getBufferInfo(env, argv[i], &bd, &bl);
                    char hex[40];
                    size_t ho = 0;
                    const unsigned char* bb = static_cast<const unsigned char*>(bd);
                    for (size_t k = 0; k < bl && k < 14; ++k) {
                        ho += static_cast<size_t>(snprintf(hex + ho, sizeof(hex) - ho - 1, "%02x", bb[k]));
                    }
                    off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "[%zu]buf=%zu hex=%s|", i, bl, hex));
                } else {
                    napi_value names = nullptr;
                    uint32_t keys = 0;
                    if (g_api.getPropertyNames != nullptr && g_api.getPropertyNames(env, argv[i], &names) == 0 && names != nullptr) {
                        g_api.getArrayLength(env, names, &keys);
                    }
                    off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "[%zu]obj(arr=%d,keys=%u):", i, isArr ? 1 : 0, keys));
                    for (uint32_t k = 0; k < keys && k < 8; ++k) {
                        napi_value nm = nullptr;
                        char key[64];
                        key[0] = 0;
                        size_t kn = 0;
                        if (g_api.getElement != nullptr) {
                            g_api.getElement(env, names, k, &nm);
                        }
                        if (nm != nullptr && g_api.getValueStringUtf8 != nullptr) {
                            g_api.getValueStringUtf8(env, nm, key, sizeof(key) - 1, &kn);
                        }
                        int32_t vt = -1;
                        napi_value val = nullptr;
                        if (nm != nullptr && g_api.getProperty != nullptr) {
                            g_api.getProperty(env, argv[i], nm, &val);
                        }
                        if (val != nullptr && g_api.typeOf != nullptr) {
                            g_api.typeOf(env, val, &vt);
                        }
                        off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "%s:t%d,", key, vt));
                    }
                    off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "|"));
                }
            } else {
                off += static_cast<size_t>(snprintf(g_ssoLastArgs + off, sizeof(g_ssoLastArgs) - off - 1, "[%zu]type=%d|", i, t));
            }
        }
        LogLine("[live] %s", g_ssoLastArgs);
    }
    SsoPair* pair = static_cast<SsoPair*>(data);
    if (pair == nullptr || g_api.getReferenceValue == nullptr) {
        return nullptr;
    }
    napi_value owner = nullptr;
    napi_value fn = nullptr;
    g_api.getReferenceValue(env, pair->ownerRef, &owner);
    g_api.getReferenceValue(env, pair->fnRef, &fn);
    if (fn == nullptr) {
        return nullptr;
    }
    napi_value out = nullptr;
    const int rc = g_api.callFunction(env, owner, fn, argc, argc > 0 ? argv : nullptr, &out);
    if (rc != 0) {
        LogLine("[live] forward rc=%d", rc);
    }
    return out;
}

int HookedSetNamedProperty(napi_env env, napi_value object, const char* utf8name, napi_value value) {
    if (g_origSetNamedProperty == nullptr) {
        return 1;
    if (utf8name != nullptr) {
        const int total = g_namedCount.load();
        bool known = false;
        for (int i = 0; i < total; ++i) {
            if (strcmp(g_namedExports[i].name, utf8name) == 0) {
                known = true;
                break;
            }
        }
        if (!known && total < 2048) {
            NamedExport& rec = g_namedExports[total];
            snprintf(rec.name, sizeof(rec.name), "%s", utf8name);
            rec.fn = reinterpret_cast<void*>(value);
            rec.owner = reinterpret_cast<void*>(object);
            g_namedCount.fetch_add(1);
            LogLine("[named] %s", utf8name);
        }
        if ((strstr(utf8name, "sendSSO") != nullptr || strstr(utf8name, "SSO") != nullptr) &&
            g_api.createReference != nullptr && g_api.typeOf != nullptr) {
            int32_t vtype = -1;
            g_api.typeOf(env, value, &vtype);
            g_ssoValueType.store(vtype);
            char ctor[96];
            ctor[0] = 0;
            napi_value ctorVal = nullptr;
            napi_value ctorName = nullptr;
            if (g_api.getNamedProperty != nullptr && g_api.getValueStringUtf8 != nullptr &&
                g_api.getNamedProperty(env, object, "constructor", &ctorVal) == 0 && ctorVal != nullptr &&
                g_api.getNamedProperty(env, ctorVal, "name", &ctorName) == 0 && ctorName != nullptr) {
                size_t cn = 0;
                g_api.getValueStringUtf8(env, ctorName, ctor, sizeof(ctor) - 1, &cn);
            }
            int onSession = 0;
            napi_value sessVal = nullptr;
            if (g_sessionRef != nullptr && g_api.getReferenceValue != nullptr &&
                g_api.getReferenceValue(env, g_sessionRef, &sessVal) == 0 && sessVal != nullptr && sessVal == object) {
                onSession = 1;
            }
            LogLine("[named] SSO name=%s type=%d owner=%p ctor=%s onSession=%d",
                    utf8name, vtype, reinterpret_cast<void*>(object), ctor, onSession);
            napi_ref_t objRef = nullptr;
            napi_ref_t fnRef = nullptr;
            if (g_api.createReference(env, object, 1, &objRef) == 0 && objRef != nullptr) {
                g_ssoOwnerRef = objRef;
            }
            if (g_api.createReference(env, value, 1, &fnRef) == 0 && fnRef != nullptr) {
                g_ssoFnRef = fnRef;
            }
            LogLine("[named] sso refs owner=%p fn=%p", reinterpret_cast<void*>(g_ssoOwnerRef), reinterpret_cast<void*>(g_ssoFnRef));
            napi_value liveProxy = nullptr;
            if (vtype == 7 && g_api.createFunction != nullptr) {
                const int slot = g_ssoPairCount.load();
                if (slot < 8) {
                    SsoPair& p = g_ssoPairs[slot];
                    p.ownerRef = g_ssoOwnerRef;
                    p.fnRef = g_ssoFnRef;
                    g_ssoPairCount.fetch_add(1);
                    if (g_api.createFunction(env, "ssoLiveProxy", NAPI_AUTO_LENGTH, &SsoLiveProxy, reinterpret_cast<void*>(&g_ssoPairs[slot]), &liveProxy) == 0 && liveProxy != nullptr) {
                        LogLine("[named] sso replaced by live proxy slot=%d", slot);
                        return g_origSetNamedProperty(env, object, utf8name, liveProxy);
                    }
                }
            }
        }
    }
    }
    return g_origSetNamedProperty(env, object, utf8name, value);
}

napi_value ExportsValue(napi_env env) {
    if (g_exportsRef == nullptr || g_api.getReferenceValue == nullptr) {
        return nullptr;
    }
    napi_value out = nullptr;
    if (g_api.getReferenceValue(env, g_exportsRef, &out) != 0) {
        return nullptr;
    }
    return out;
}


std::atomic<bool> g_bridgeAlive{false};

napi_value NewBridgeJsCallback(napi_env env, napi_callback_info info) {
    return nullptr;
}

void ShutdownTsfn() {
    napi_threadsafe_function tsfn = g_sendTsfn.exchange(nullptr);
    if (tsfn != nullptr && g_api.releaseThreadsafe != nullptr) {
        g_api.releaseThreadsafe(tsfn, 1);
    }
}

void BridgeCallJs(napi_env env, napi_value jsCb, void* context, void* data) {
    SendBridgeRequest* req = static_cast<SendBridgeRequest*>(data);
    if (req == nullptr) {
        return;
    }
    LogLine("[bridge] dispatch cmd=%s reqId=%u", req->cmd, req->requestId);
    if (g_api.getReferenceValue == nullptr || g_api.callFunction == nullptr) {
        LogLine("[bridge] api missing");
        delete req;
        return;
    }
    napi_value exports = nullptr;
    if (g_exportsRef == nullptr || g_api.getReferenceValue(env, g_exportsRef, &exports) != 0 || exports == nullptr) {
        LogLine("[bridge] exports ref invalid");
        delete req;
        return;
    }
    napi_value undefined = nullptr;
    if (g_api.getUndefined != nullptr) {
        g_api.getUndefined(env, &undefined);
    }
    napi_value argv[2];
    argv[0] = nullptr;
    argv[1] = nullptr;
    g_api.createStringUtf8(env, req->cmd, NAPI_AUTO_LENGTH, &argv[0]);
    if (argv[0] == nullptr) {
        LogLine("[bridge] cmd string failed");
        delete req;
        return;
    }
    if (g_api.createBufferCopy != nullptr && !req->body.empty()) {
        g_api.createBufferCopy(env, req->body.size(), req->body.data(), nullptr, &argv[1]);
    }
    napi_value target = nullptr;
    if (g_api.getNamedProperty == nullptr) {
        LogLine("[bridge] getNamedProperty missing");
        nexuslab_linux_hook_send_reply(req->requestId, -7, "", 0);
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__try2") == 0) {
        const int shape = (req->body.empty() ? 0 : (req->body[0] - '0'));
        char diag[1200];
        size_t off = 0;
        diag[0] = 0;
        const int pairs = g_ssoPairCount.load();
        off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "pairs=%d shape=%d|", pairs, shape));
        if (pairs < 1) {
            nexuslab_linux_hook_send_reply(req->requestId, -1, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value owner = nullptr;
        napi_value fn = nullptr;
        g_api.getReferenceValue(env, g_ssoPairs[0].ownerRef, &owner);
        g_api.getReferenceValue(env, g_ssoPairs[0].fnRef, &fn);
        int32_t ownerType = -1;
        int32_t fnType = -1;
        if (owner != nullptr) { g_api.typeOf(env, owner, &ownerType); }
        if (fn != nullptr) { g_api.typeOf(env, fn, &fnType); }
        off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "ownerT=%d fnT=%d|", ownerType, fnType));
        if (fnType != 7) {
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "not-a-function"));
            nexuslab_linux_hook_send_reply(req->requestId, -2, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value obj = nullptr;
        napi_value buf = nullptr;
        napi_value str = nullptr;
        g_api.createObject(env, &obj);
        g_api.createBufferCopy(env, 4, "\x08\x01\x12\x00", nullptr, &buf);
        g_api.createStringUtf8(env, "trpc.qqhealth_report.HealthReport.WriteHealthReport", NAPI_AUTO_LENGTH, &str);
        napi_value argv[2];
        size_t argc = 0;
        const char* label = "";
        if (shape == 0) { label = "str+buf"; argv[0] = str; argv[1] = buf; argc = 2; }
        else if (shape == 1) { label = "str"; argv[0] = str; argc = 1; }
        else if (shape == 2) { label = "buf"; argv[0] = buf; argc = 1; }
        else if (shape == 3) { label = "obj{}";  argv[0] = obj; argc = 1; }
        else if (shape == 4) { label = "noargs"; argc = 0; }
        else {
            label = "obj{cmd,body}";
            g_api.setNamedProperty(env, obj, "cmd", str);
            g_api.setNamedProperty(env, obj, "body", buf);
            argv[0] = obj;
            argc = 1;
        }
        napi_value out = nullptr;
        const int rc = g_api.callFunction(env, owner, fn, argc, argc > 0 ? argv : nullptr, &out);
        char ex[400];
        ex[0] = 0;
        napi_value exc = nullptr;
        if (g_api.getLastException != nullptr && g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
            napi_value es = nullptr;
            if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &es) == 0 && es != nullptr) {
                size_t n = 0;
                g_api.getValueStringUtf8(env, es, ex, sizeof(ex) - 1, &n);
            }
        }
        int32_t outType = -1;
        if (out != nullptr) { g_api.typeOf(env, out, &outType); }
        off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "%s rc=%d outT=%d exc=%.200s", label, rc, outType, ex));
        LogLine("[try2] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__try") == 0) {
        char diag[2048];
        size_t off = 0;
        diag[0] = 0;
        napi_value owner = nullptr;
        napi_value fn = nullptr;
        if (g_ssoOwnerRef == nullptr || g_ssoFnRef == nullptr) {
            const char* m = "no sso refs";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        g_api.getReferenceValue(env, g_ssoOwnerRef, &owner);
        g_api.getReferenceValue(env, g_ssoFnRef, &fn);
        int32_t fnType = -1;
        if (fn != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, fn, &fnType);
        }
        LogLine("[try] owner=%p fn=%p type=%d", reinterpret_cast<void*>(owner), reinterpret_cast<void*>(fn), fnType);
        if (fnType != 7) {
            char msg[256];
            snprintf(msg, sizeof(msg), "captured value is not a function (type=%d)", fnType);
            LogLine("[try] %s", msg);
            nexuslab_linux_hook_send_reply(req->requestId, -2, msg, static_cast<uint32_t>(strlen(msg)));
            delete req;
            return;
        }
        napi_value obj = nullptr;
        napi_value buf = nullptr;
        napi_value str = nullptr;
        g_api.createObject(env, &obj);
        g_api.createBufferCopy(env, 2, "\x08\x01", nullptr, &buf);
        g_api.createStringUtf8(env, "trpc.Test.Ping", NAPI_AUTO_LENGTH, &str);
        for (int a = 0; a < 6; ++a) {
            napi_value out = nullptr;
            napi_value argv[2];
            size_t argc = 0;
            const char* label = "";
            if (a == 0) { label = "noargs"; }
            else if (a == 1) { label = "obj{}"; argv[0] = obj; argc = 1; }
            else if (a == 2) { label = "str"; argv[0] = str; argc = 1; }
            else if (a == 3) { label = "buf"; argv[0] = buf; argc = 1; }
            else if (a == 4) {
                g_api.setNamedProperty(env, obj, "cmd", str);
                g_api.setNamedProperty(env, obj, "body", buf);
                label = "obj{cmd,body}";
                argv[0] = obj;
                argc = 1;
            } else {
                label = "str+buf";
                argv[0] = str;
                argv[1] = buf;
                argc = 2;
            }
            const int rc = g_api.callFunction(env, owner, fn, argc, argc > 0 ? argv : nullptr, &out);
            char ex[240];
            ex[0] = 0;
            napi_value exc = nullptr;
            if (g_api.getLastException != nullptr && g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
                napi_value es = nullptr;
                if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &es) == 0 && es != nullptr) {
                    size_t n = 0;
                    g_api.getValueStringUtf8(env, es, ex, sizeof(ex) - 1, &n);
                }
            }
            LogLine("[try] %s rc=%d exc=%s", label, rc, ex);
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "%s=>%d:%s|", label, rc, ex));
        }
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__named") == 0) {
        char buf[8192];
        size_t off = 0;
        buf[0] = 0;
        const int total = g_namedCount.load();
        for (int i = 0; i < total && off + 140 < sizeof(buf); ++i) {
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off - 1, "%s;", g_namedExports[i].name));
        }
        LogLine("[bridge] named total=%d", total);
        LogLine("[bridge] NAMEDLIST %s", buf);
        nexuslab_linux_hook_send_reply(req->requestId, 0, buf, static_cast<uint32_t>(off));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__nat") == 0) {
        char diag[1024];
        size_t off = 0;
        diag[0] = 0;
        const char* path = LocateWrapperPath();
        off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "path=%.120s|", path != nullptr ? path : "(null)"));
        void* handle = nullptr;
        if (path != nullptr) {
            handle = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "handle=%p dlerr=%.60s|", handle, handle != nullptr ? "" : dlerror()));
        }
        if (handle != nullptr) {
            void* s1 = dlsym(handle, kCreateNTSym);
            g_fnCreateNT = s1; g_fnCreateGPro = dlsym(handle, kCreateGProSym); g_fnSendPacket = dlsym(handle, kSendPacketSym);
            void* s2 = dlsym(handle, kCreateGProSym);
            void* s3 = dlsym(handle, kSendPacketSym);
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "createNT=%p createGPro=%p sendPacket=%p|", s1, s2, s3));
        }
        LogLine("[nat] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__nts") == 0) {
        char diag[1024];
        size_t off = 0;
        diag[0] = 0;
        if (g_fnCreateNT == nullptr) {
            const char* m = "no createNT ptr";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        CrShortString cs;
        memset(&cs, 0, sizeof(cs));
        InitCrString(cs, "nt_1");
        typedef void* (*CreateFn)(const void*);
        CreateFn fn = reinterpret_cast<CreateFn>(g_fnCreateNT);
        void* shell = fn(&cs);
        off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "shell=%p|", shell));
        if (shell != nullptr) {
            void** vt = *reinterpret_cast<void***>(shell);
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "vt=%p|", reinterpret_cast<void*>(vt)));
            if (vt != nullptr) {
                for (int i = 0; i < 8; ++i) {
                    off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "v%d=%p ", i, vt[i]));
                }
            }
        }
        LogLine("[nts] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__wrap") == 0) {
        char diag[1800];
        size_t off = 0;
        diag[0] = 0;
        napi_value sess = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        if (g_api.unwrap == nullptr) {
            const char* m = "no napi_unwrap";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        LocateWrapperPath();
        void* native = nullptr;
        const int urc = g_api.unwrap(env, sess, &native);
        off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "urc=%d native=%p base=%p|", urc, native, reinterpret_cast<void*>(g_wrapperBase)));
        if (native != nullptr) {
            void** vt = *reinterpret_cast<void***>(native);
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "vt=%p|", reinterpret_cast<void*>(vt)));
            if (vt != nullptr) {
                for (int i = 0; i < 20; ++i) {
                    const uintptr_t fnAddr = reinterpret_cast<uintptr_t>(vt[i]);
                    const uintptr_t rel = fnAddr >= g_wrapperBase ? fnAddr - g_wrapperBase : 0;
                    off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "v%d=0x%lx ", i, static_cast<unsigned long>(rel)));
                }
            }
        }
        LogLine("[wrap] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__sl") == 0) {
        char diag[300];
        diag[0] = 0;
        void* pp = dlsym(RTLD_DEFAULT, "snowluma_linux_hook_start_dynamic");
        if (pp == nullptr) {
            const char* m = "no snowluma sym";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        typedef int (*SlStartFn)();
        SlStartFn fn = reinterpret_cast<SlStartFn>(pp);
        const int slrc = fn();
        snprintf(diag, sizeof(diag), "slstart rc=%d", slrc);
        LogLine("[sl] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__callgm") == 0) {
        char diag[300];
        diag[0] = 0;
        napi_value sess = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value fn = nullptr;
        const int prc = g_api.getNamedProperty(env, sess, "getMsgService", &fn);
        int32_t ft = -1;
        if (prc == 0 && fn != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, fn, &ft);
        }
        if (prc != 0 || fn == nullptr || ft != 7) {
            snprintf(diag, sizeof(diag), "getMsgService prc=%d ft=%d", prc, ft);
            LogLine("[callgm] %s", diag);
            nexuslab_linux_hook_send_reply(req->requestId, -2, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value out = nullptr;
        const int rc = g_api.callFunction(env, sess, fn, 0, nullptr, &out);
        int32_t ot = -1;
        if (rc == 0 && out != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, out, &ot);
        }
        if (rc == 0 && out != nullptr && ot == 6 && g_api.createReference != nullptr) {
            napi_ref_t fresh = nullptr;
            if (g_api.createReference(env, out, 1, &fresh) == 0 && fresh != nullptr) {
                g_msgRef = fresh;
                LogLine("[callgm] msgService captured type=%d", ot);
            }
        }
        snprintf(diag, sizeof(diag), "callgm rc=%d type=%d msgref=%d", rc, ot, g_msgRef != nullptr ? 1 : 0);
        LogLine("[callgm] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__propgm") == 0) {
        char diag[400];
        diag[0] = 0;
        char name[128];
        size_t copyLen = req->body.size() < sizeof(name) - 1 ? req->body.size() : sizeof(name) - 1;
        memcpy(name, req->body.data(), copyLen);
        name[copyLen] = 0;
        napi_value gm = nullptr;
        if (g_msgRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_msgRef, &gm) != 0 || gm == nullptr) {
            const char* m = "no msgService";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value val = nullptr;
        const int rc = g_api.getNamedProperty(env, gm, name, &val);
        int32_t t = -1;
        if (rc == 0 && val != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, val, &t);
        }
        snprintf(diag, sizeof(diag), "gmprop=%s rc=%d type=%d", name, rc, t);
        LogLine("[gmprop] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__keysgm") == 0) {
        napi_value gm = nullptr;
        if (g_msgRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_msgRef, &gm) != 0 || gm == nullptr) {
            const char* m = "no msgService";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        ReplyObjectDeep(env, req->requestId, gm);
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__jskeysgm") == 0) {
        napi_value gm = nullptr;
        if (g_msgRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_msgRef, &gm) != 0 || gm == nullptr) {
            const char* m = "no msgService";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        ReplyJsKeyDump(env, req->requestId, gm);
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__jskeyssess") == 0) {
        napi_value sess = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        ReplyJsKeyDump(env, req->requestId, sess);
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__svc") == 0) {
        char diag[300];
        diag[0] = 0;
        char name[128];
        size_t copyLen = req->body.size() < sizeof(name) - 1 ? req->body.size() : sizeof(name) - 1;
        memcpy(name, req->body.data(), copyLen);
        name[copyLen] = 0;
        napi_value sess = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value fn = nullptr;
        int32_t ft = -1;
        if (g_api.getNamedProperty(env, sess, name, &fn) != 0 || fn == nullptr) {
            snprintf(diag, sizeof(diag), "svc=%s nofn", name);
            nexuslab_linux_hook_send_reply(req->requestId, -2, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        if (g_api.typeOf != nullptr) {
            g_api.typeOf(env, fn, &ft);
        }
        if (ft != 7) {
            snprintf(diag, sizeof(diag), "svc=%s type=%d", name, ft);
            nexuslab_linux_hook_send_reply(req->requestId, -3, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value out = nullptr;
        const int rc = g_api.callFunction(env, sess, fn, 0, nullptr, &out);
        int32_t ot = -1;
        if (rc == 0 && out != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, out, &ot);
        }
        LogLine("[svc] %s rc=%d type=%d", name, rc, ot);
        if (rc == 0 && out != nullptr && ot == 6 && g_api.createReference != nullptr) {
            napi_ref_t fresh = nullptr;
            if (g_api.createReference(env, out, 1, &fresh) == 0 && fresh != nullptr) {
                g_svcRef = fresh;
                ReplyJsKeyDump(env, req->requestId, out);
                delete req;
                return;
            }
        }
        snprintf(diag, sizeof(diag), "svc=%s rc=%d type=%d", name, rc, ot);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__keyssvc") == 0) {
        napi_value svc = nullptr;
        if (g_svcRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_svcRef, &svc) != 0 || svc == nullptr) {
            const char* m = "no svc";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        ReplyJsKeyDump(env, req->requestId, svc);
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__callsvc") == 0) {
        char diag[1200];
        diag[0] = 0;
        char raw[160];
        size_t copyLen = req->body.size() < sizeof(raw) - 1 ? req->body.size() : sizeof(raw) - 1;
        memcpy(raw, req->body.data(), copyLen);
        raw[copyLen] = 0;
        int shape = 2;
        char* bar = strchr(raw, '|');
        if (bar != nullptr) {
            *bar = 0;
            shape = atoi(bar + 1);
        }
        napi_value svc = nullptr;
        if (g_svcRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_svcRef, &svc) != 0 || svc == nullptr) {
            const char* m = "no svc";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value fn = nullptr;
        int32_t ft = -1;
        if (g_api.getNamedProperty(env, svc, raw, &fn) != 0 || fn == nullptr) {
            snprintf(diag, sizeof(diag), "callsvc=%s nofn", raw);
            nexuslab_linux_hook_send_reply(req->requestId, -2, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        if (g_api.typeOf != nullptr) {
            g_api.typeOf(env, fn, &ft);
        }
        if (ft != 7) {
            snprintf(diag, sizeof(diag), "callsvc=%s type=%d", raw, ft);
            nexuslab_linux_hook_send_reply(req->requestId, -3, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value argv[2];
        size_t argc = 0;
        if (shape >= 1) {
            napi_value str = nullptr;
            g_api.createStringUtf8(env, "OidbSvcTrpcTcp.0x9154_1", NAPI_AUTO_LENGTH, &str);
            argv[argc++] = str;
        }
        if (shape >= 2) {
            napi_value buf = nullptr;
            g_api.createBufferCopy(env, 2, "\x08\x01", nullptr, &buf);
            argv[argc++] = buf;
        }
        napi_value out = nullptr;
        const int rc = g_api.callFunction(env, svc, fn, argc, argc > 0 ? argv : nullptr, &out);
        int32_t ot = -1;
        if (rc == 0 && out != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, out, &ot);
        }
        int promised = 0;
        if (rc == 0 && out != nullptr && g_api.isPromise != nullptr) {
            bool isP = false;
            if (g_api.isPromise(env, out, &isP) == 0 && isP) {
                const int slot = g_pendingPromiseCount.load();
                if (slot < 8) {
                    g_pendingPromises[slot].requestId = req->requestId;
                    snprintf(g_pendingPromises[slot].method, sizeof(g_pendingPromises[slot].method), "%s", raw);
                    g_pendingPromiseCount.fetch_add(1);
                    napi_value thenFn = nullptr;
                    if (g_api.getNamedProperty(env, out, "then", &thenFn) == 0 && thenFn != nullptr) {
                        napi_value onOk = nullptr;
                        napi_value onErr = nullptr;
                        napi_value noop = nullptr;
                        g_api.createFunction(env, "promiseOk", NAPI_AUTO_LENGTH, &PromiseResolveCb, &g_pendingPromises[slot], &onOk);
                        g_api.createFunction(env, "promiseErr", NAPI_AUTO_LENGTH, &PromiseRejectCb, &g_pendingPromises[slot], &onErr);
                        napi_value thenArgs[2];
                        thenArgs[0] = onOk;
                        thenArgs[1] = onErr;
                        if (g_api.callFunction(env, out, thenFn, 2, thenArgs, &noop) == 0) {
                            promised = 1;
                        }
                    }
                }
            }
        }
        char ex[300];
        ex[0] = 0;
        if (rc != 0 && g_api.getLastException != nullptr) {
            napi_value exc = nullptr;
            if (g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
                napi_value es = nullptr;
                if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &es) == 0 && es != nullptr &&
                    g_api.getValueStringUtf8 != nullptr) {
                    size_t exLen = 0;
                    g_api.getValueStringUtf8(env, es, ex, sizeof(ex) - 1, &exLen);
                }
            }
        }
        snprintf(diag, sizeof(diag), "callsvc=%s shape=%d rc=%d out=%d promised=%d exc=%s", raw, shape, rc, ot, promised, ex);
        LogLine("[callsvc] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__callsext") == 0) {
        char diag[1200];
        diag[0] = 0;
        char raw[200];
        size_t copyLen = req->body.size() < sizeof(raw) - 1 ? req->body.size() : sizeof(raw) - 1;
        memcpy(raw, req->body.data(), copyLen);
        raw[copyLen] = 0;
        char* bar = strchr(raw, '|');
        const char* spec = "";
        if (bar != nullptr) {
            *bar = 0;
            spec = bar + 1;
        }
        napi_value svc = nullptr;
        napi_value gm = nullptr;
        napi_value owner = nullptr;
        if (g_svcRef != nullptr && g_api.getReferenceValue != nullptr &&
            g_api.getReferenceValue(env, g_svcRef, &svc) == 0 && svc != nullptr) {
            owner = svc;
        } else if (g_msgRef != nullptr && g_api.getReferenceValue != nullptr &&
                   g_api.getReferenceValue(env, g_msgRef, &gm) == 0 && gm != nullptr) {
            owner = gm;
        }
        if (owner == nullptr) {
            const char* m = "no service";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value fn = nullptr;
        int32_t ft = -1;
        if (g_api.getNamedProperty(env, owner, raw, &fn) != 0 || fn == nullptr) {
            snprintf(diag, sizeof(diag), "callsext=%s nofn", raw);
            nexuslab_linux_hook_send_reply(req->requestId, -2, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        if (g_api.typeOf != nullptr) {
            g_api.typeOf(env, fn, &ft);
        }
        if (ft != 7) {
            snprintf(diag, sizeof(diag), "callsext=%s type=%d", raw, ft);
            nexuslab_linux_hook_send_reply(req->requestId, -3, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value argv[6];
        size_t argc = 0;
        for (const char* p = spec; *p != 0 && argc < 6; ++p) {
            if (*p == ',') {
                continue;
            }
            if (*p == 's') {
                napi_value v = nullptr;
                g_api.createStringUtf8(env, "OidbSvcTrpcTcp.0x9154_1", NAPI_AUTO_LENGTH, &v);
                argv[argc++] = v;
            } else if (*p == 'b') {
                napi_value v = nullptr;
                g_api.createBufferCopy(env, 2, "\x08\x01", nullptr, &v);
                argv[argc++] = v;
            } else if (*p == 'i') {
                napi_value v = nullptr;
                g_api.createInt32(env, 0, &v);
                argv[argc++] = v;
            } else if (*p == 'f') {
                napi_value v = nullptr;
                g_api.createFunction(env, "argsProbe", NAPI_AUTO_LENGTH, &ArgsProbeCb, nullptr, &v);
                argv[argc++] = v;
            } else if (*p == 'u') {
                napi_value v = nullptr;
                if (g_api.getUndefined != nullptr) {
                    g_api.getUndefined(env, &v);
                }
                argv[argc++] = v;
            } else if (*p == 'o') {
                napi_value v = nullptr;
                g_api.createObject(env, &v);
                argv[argc++] = v;
            }
        }
        napi_value out = nullptr;
        const int rc = g_api.callFunction(env, owner, fn, argc, argc > 0 ? argv : nullptr, &out);
        int32_t ot = -1;
        if (rc == 0 && out != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, out, &ot);
        }
        char ex[300];
        ex[0] = 0;
        if (rc != 0 && g_api.getLastException != nullptr) {
            napi_value exc = nullptr;
            if (g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
                napi_value es = nullptr;
                if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &es) == 0 && es != nullptr &&
                    g_api.getValueStringUtf8 != nullptr) {
                    size_t exLen = 0;
                    g_api.getValueStringUtf8(env, es, ex, sizeof(ex) - 1, &exLen);
                }
            }
        }
        snprintf(diag, sizeof(diag), "callsext=%s spec=%s argc=%zu rc=%d out=%d exc=%s", raw, spec, argc, rc, ot, ex);
        LogLine("[callsext] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__callm") == 0) {
        char diag[1200];
        diag[0] = 0;
        char name[128];
        size_t copyLen = req->body.size() < sizeof(name) - 1 ? req->body.size() : sizeof(name) - 1;
        memcpy(name, req->body.data(), copyLen);
        name[copyLen] = 0;
        napi_value gm = nullptr;
        if (g_msgRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_msgRef, &gm) != 0 || gm == nullptr) {
            const char* m = "no msgService";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value fn = nullptr;
        int32_t ft = -1;
        if (g_api.getNamedProperty(env, gm, name, &fn) != 0 || fn == nullptr) {
            snprintf(diag, sizeof(diag), "callm=%s nofn", name);
            LogLine("[callm] %s", diag);
            nexuslab_linux_hook_send_reply(req->requestId, -2, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        if (g_api.typeOf != nullptr) {
            g_api.typeOf(env, fn, &ft);
        }
        if (ft != 7) {
            snprintf(diag, sizeof(diag), "callm=%s type=%d", name, ft);
            LogLine("[callm] %s", diag);
            nexuslab_linux_hook_send_reply(req->requestId, -3, diag, static_cast<uint32_t>(strlen(diag)));
            delete req;
            return;
        }
        napi_value argv[2];
        napi_value str = nullptr;
        napi_value buf = nullptr;
        g_api.createStringUtf8(env, "OidbSvcTrpcTcp.0x9154_1", NAPI_AUTO_LENGTH, &str);
        g_api.createBufferCopy(env, 2, "\x08\x01", nullptr, &buf);
        argv[0] = str;
        argv[1] = buf;
        napi_value out = nullptr;
        const int rc = g_api.callFunction(env, gm, fn, 2, argv, &out);
        int32_t ot = -1;
        if (rc == 0 && out != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, out, &ot);
        }
        int promised = 0;
        if (rc == 0 && out != nullptr && g_api.isPromise != nullptr) {
            bool isP = false;
            if (g_api.isPromise(env, out, &isP) == 0 && isP) {
                const int slot = g_pendingPromiseCount.load();
                if (slot < 8) {
                    g_pendingPromises[slot].requestId = req->requestId;
                    snprintf(g_pendingPromises[slot].method, sizeof(g_pendingPromises[slot].method), "%s", name);
                    g_pendingPromiseCount.fetch_add(1);
                    napi_value thenFn = nullptr;
                    if (g_api.getNamedProperty(env, out, "then", &thenFn) == 0 && thenFn != nullptr) {
                        napi_value onOk = nullptr;
                        napi_value onErr = nullptr;
                        napi_value noop = nullptr;
                        g_api.createFunction(env, "promiseOk", NAPI_AUTO_LENGTH, &PromiseResolveCb, &g_pendingPromises[slot], &onOk);
                        g_api.createFunction(env, "promiseErr", NAPI_AUTO_LENGTH, &PromiseRejectCb, &g_pendingPromises[slot], &onErr);
                        napi_value thenArgs[2];
                        thenArgs[0] = onOk;
                        thenArgs[1] = onErr;
                        if (g_api.callFunction(env, out, thenFn, 2, thenArgs, &noop) == 0) {
                            promised = 1;
                        }
                    }
                }
            }
        }
        char ex[300];
        ex[0] = 0;
        if (rc != 0 && g_api.getLastException != nullptr) {
            napi_value exc = nullptr;
            if (g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
                napi_value es = nullptr;
                if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &es) == 0 && es != nullptr &&
                    g_api.getValueStringUtf8 != nullptr) {
                    size_t exLen = 0;
                    g_api.getValueStringUtf8(env, es, ex, sizeof(ex) - 1, &exLen);
                }
            }
        }
        snprintf(diag, sizeof(diag), "callm=%s rc=%d out=%d promised=%d exc=%s", name, rc, ot, promised, ex);
        LogLine("[callm] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__prop") == 0) {
        char diag[400];
        diag[0] = 0;
        char name[128];
        size_t copyLen = req->body.size() < sizeof(name) - 1 ? req->body.size() : sizeof(name) - 1;
        memcpy(name, req->body.data(), copyLen);
        name[copyLen] = 0;
        napi_value sess = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        napi_value val = nullptr;
        const int rc = g_api.getNamedProperty(env, sess, name, &val);
        int32_t t = -1;
        if (rc == 0 && val != nullptr && g_api.typeOf != nullptr) {
            g_api.typeOf(env, val, &t);
        }
        snprintf(diag, sizeof(diag), "prop=%s rc=%d type=%d", name, rc, t);
        LogLine("[prop] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(strlen(diag)));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__hookpush") == 0) {
        char diag[600];
        size_t off = 0;
        diag[0] = 0;
        napi_value sess = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue == nullptr ||
            g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        for (int i = 0; g_pushNames[i][0] != 0; ++i) {
            napi_value cur = nullptr;
            if (g_api.getNamedProperty == nullptr ||
                g_api.getNamedProperty(env, sess, g_pushNames[i], &cur) != 0 || cur == nullptr) {
                off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off, "%s:miss;", g_pushNames[i]));
                continue;
            }
            napi_value cb = nullptr;
            if (g_api.createFunction == nullptr ||
                g_api.createFunction(env, g_pushNames[i], NAPI_AUTO_LENGTH, &PushProbeCb, g_pushNames[i], &cb) != 0 ||
                cb == nullptr) {
                off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off, "%s:mkcbfail;", g_pushNames[i]));
                continue;
            }
            const int rc = g_api.setNamedProperty != nullptr
                               ? g_api.setNamedProperty(env, sess, g_pushNames[i], cb)
                               : -99;
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off, "%s:rc%d;", g_pushNames[i], rc));
        }
        LogLine("[hookpush] %s", diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(off));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__names") == 0) {
        char buf[6144];
        size_t off = 0;
        buf[0] = 0;
        const int total = g_captureSlots.load();
        for (int i = 0; i < total && off + 140 < sizeof(buf); ++i) {
            const CaptureSlot& s = g_captureTable[i];
            if (s.name[0] == 0) {
                continue;
            }
            off += static_cast<size_t>(snprintf(buf + off, sizeof(buf) - off - 1, "%d:%s;", i, s.name));
        }
        LogLine("[bridge] names total=%d", total);
        LogLine("[bridge] NAMELIST %s", buf);
        nexuslab_linux_hook_send_reply(req->requestId, 0, buf, static_cast<uint32_t>(off));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__call") == 0) {
        char diag[2048];
        size_t off = 0;
        diag[0] = 0;
        napi_value sess = nullptr;
        napi_value fn = nullptr;
        if (g_sessionRef == nullptr || g_api.getReferenceValue(env, g_sessionRef, &sess) != 0 || sess == nullptr) {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        if (g_api.getNamedProperty(env, sess, "sendSSORequest", &fn) != 0 || fn == nullptr) {
            const char* m = "no sendSSORequest";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, static_cast<uint32_t>(strlen(m)));
            delete req;
            return;
        }
        const char* errText = nullptr;
        napi_value argv[3];
        napi_value obj = nullptr;
        napi_value buf = nullptr;
        napi_value str = nullptr;
        napi_value num = nullptr;
        g_api.createObject(env, &obj);
        g_api.createBufferCopy(env, 2, "", nullptr, &buf);
        g_api.createStringUtf8(env, "trpc.Test.Ping", NAPI_AUTO_LENGTH, &str);
        g_api.createInt32(env, 0, &num);

        struct Attempt { const char* label; size_t argc; };
        for (int a = 0; a < 6; ++a) {
            napi_value out = nullptr;
            int rc = -1;
            if (a == 0) {
                rc = g_api.callFunction(env, sess, fn, 0, nullptr, &out);
                errText = "noargs";
            } else if (a == 1) {
                argv[0] = obj;
                rc = g_api.callFunction(env, sess, fn, 1, argv, &out);
                errText = "obj{}";
            } else if (a == 2) {
                argv[0] = str;
                rc = g_api.callFunction(env, sess, fn, 1, argv, &out);
                errText = "str";
            } else if (a == 3) {
                argv[0] = buf;
                rc = g_api.callFunction(env, sess, fn, 1, argv, &out);
                errText = "buf";
            } else if (a == 4) {
                g_api.setNamedProperty(env, obj, "cmd", str);
                g_api.setNamedProperty(env, obj, "body", buf);
                argv[0] = obj;
                rc = g_api.callFunction(env, sess, fn, 1, argv, &out);
                errText = "obj{cmd,body}";
            } else {
                argv[0] = str;
                argv[1] = buf;
                rc = g_api.callFunction(env, sess, fn, 2, argv, &out);
                errText = "str+buf";
            }
            char ex[300];
            ex[0] = 0;
            size_t exLen = 0;
            napi_value exc = nullptr;
            if (g_api.getLastException != nullptr && g_api.getLastException(env, &exc) == 0 && exc != nullptr) {
                napi_value es = nullptr;
                if (g_api.coerceToString != nullptr && g_api.coerceToString(env, exc, &es) == 0 && es != nullptr) {
                    g_api.getValueStringUtf8(env, es, ex, sizeof(ex) - 1, &exLen);
                }
            }
            off += static_cast<size_t>(snprintf(diag + off, sizeof(diag) - off - 1, "%s=>rc%d:%s|", errText, rc, ex));
            LogLine("[bridge] call %s rc=%d exc=%s", errText, rc, ex);
        }
        (void)num;
        (void)off;
        off = strlen(diag);
        nexuslab_linux_hook_send_reply(req->requestId, 0, diag, static_cast<uint32_t>(off));
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__deep") == 0) {
        napi_value cached = nullptr;
        if (g_sessionRef != nullptr && g_api.getReferenceValue(env, g_sessionRef, &cached) == 0 && cached != nullptr) {
            DeepEnumerate(env, req->requestId, cached);
        } else {
            const char* m = "no session";
            nexuslab_linux_hook_send_reply(req->requestId, -1, m, strlen(m));
        }
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__src") == 0) {
        napi_value cached = nullptr;
        napi_value fn = nullptr;
        if (g_sessionRef != nullptr && g_api.getReferenceValue(env, g_sessionRef, &cached) == 0 && cached != nullptr) {
            g_api.getNamedProperty(env, cached, "sendSSORequest", &fn);
        }
        DumpFunctionSource(env, req->requestId, fn);
        delete req;
        return;
    }
    if (strcmp(req->cmd, "__enum") == 0) {
        ReplyWithObjectKeys(env, req->requestId, g_exportsRef != nullptr ? ExportsValue(env) : nullptr);
        delete req;
        return;
    }
    if (g_msgRef == nullptr && g_sessionRef != nullptr && g_api.getNamedProperty != nullptr &&
        g_api.callFunction != nullptr && g_api.createReference != nullptr && g_api.getReferenceValue != nullptr) {
        napi_value sess = nullptr;
        if (g_api.getReferenceValue(env, g_sessionRef, &sess) == 0 && sess != nullptr) {
            napi_value getMsg = nullptr;
            if (g_api.getNamedProperty(env, sess, "getMsgService", &getMsg) == 0 && getMsg != nullptr) {
                int32_t gt = -1;
                if (g_api.typeOf != nullptr) {
                    g_api.typeOf(env, getMsg, &gt);
                }
                if (gt == 7) {
                    napi_value gmVal = nullptr;
                    const int gmc = g_api.callFunction(env, sess, getMsg, 0, nullptr, &gmVal);
                    int32_t gmt = -1;
                    if (gmc == 0 && gmVal != nullptr && g_api.typeOf != nullptr) {
                        g_api.typeOf(env, gmVal, &gmt);
                    }
                    if (gmc == 0 && gmVal != nullptr && gmt == 6) {
                        napi_ref_t gmRef = nullptr;
                        if (g_api.createReference(env, gmVal, 1, &gmRef) == 0 && gmRef != nullptr) {
                            g_msgRef = gmRef;
                            LogLine("[bridge] msgService acquired on demand");
                        }
                    } else {
                        LogLine("[bridge] on-demand getMsgService rc=%d type=%d", gmc, gmt);
                    }
                }
            }
        }
    }
    if (g_msgRef != nullptr) {
        napi_value gm = nullptr;
        if (g_api.getReferenceValue(env, g_msgRef, &gm) == 0 && gm != nullptr) {
            napi_value ssoFn = nullptr;
            if (g_api.getNamedProperty(env, gm, "sendSsoCmdReqByContend", &ssoFn) == 0 && ssoFn != nullptr) {
                int32_t ssoType = -1;
                if (g_api.typeOf != nullptr) {
                    g_api.typeOf(env, ssoFn, &ssoType);
                }
                if (ssoType == 7) {
                    if (nexuslab_linux_hook_is_logged_in() == 0) {
                        const char* m = "not logged in: wait until QQ completes login";
                        LogLine("[bridge] %s", m);
                        nexuslab_linux_hook_send_reply(req->requestId, -3, m, static_cast<uint32_t>(strlen(m)));
                        delete req;
                        return;
                    }
                    napi_value ssoCmd = nullptr;
                    napi_value ssoBody = nullptr;
                    g_api.createStringUtf8(env, req->cmd, NAPI_AUTO_LENGTH, &ssoCmd);
                    if (g_api.createBufferCopy != nullptr) {
                        g_api.createBufferCopy(env, req->body.size(), req->body.empty() ? "" : req->body.data(), nullptr, &ssoBody);
                    }
                    napi_value ssoArgs[2];
                    ssoArgs[0] = ssoCmd;
                    ssoArgs[1] = ssoBody;
                    napi_value ssoResult = nullptr;
                    const int ssoRc = g_api.callFunction(env, gm, ssoFn, 2, ssoArgs, &ssoResult);
                    LogLine("[bridge] msf call rc=%d cmd=%s", ssoRc, req->cmd);
                    if (ssoRc != 0) {
                        ReplyWithException(env, req->requestId);
                        delete req;
                        return;
                    }
                    if (ssoResult != nullptr) {
                        bool p = false;
                        if (g_api.isPromise != nullptr) {
                            g_api.isPromise(env, ssoResult, &p);
                        }
                        if (p) {
                            napi_value thenFn = nullptr;
                            napi_value handler = nullptr;
                            if (g_api.getNamedProperty(env, ssoResult, "then", &thenFn) == 0 && thenFn != nullptr &&
                                g_api.createFunction(env, "nexuslabThen", NAPI_AUTO_LENGTH, &PromiseThenHandler,
                                                     reinterpret_cast<void*>(static_cast<uintptr_t>(req->requestId)), &handler) == 0 &&
                                handler != nullptr) {
                                napi_value chained = nullptr;
                                const int trc = g_api.callFunction(env, ssoResult, thenFn, 1, &handler, &chained);
                                LogLine("[bridge] msf then rc=%d", trc);
                                delete req;
                                return;
                            }
                        }
                    }
                    LogLine("[bridge] msf no promise result");
                    ReplyWithValue(env, req->requestId, ssoResult, 0);
                    delete req;
                    return;
                }
            }
        }
    }
    napi_value exportsObj = ExportsValue(env);
    if (exportsObj == nullptr) {
        LogLine("[bridge] exports handle missing");
        nexuslab_linux_hook_send_reply(req->requestId, -9, "", 0);
        delete req;
        return;
    }
    napi_value session = nullptr;
    if (g_sessionRef != nullptr && g_api.getReferenceValue != nullptr) {
        napi_value cached = nullptr;
        if (g_api.getReferenceValue(env, g_sessionRef, &cached) == 0 && cached != nullptr) {
            session = cached;
            LogLine("[bridge] using cached session obj=%p", reinterpret_cast<void*>(session));
        }
    }
    if (session == nullptr) {
        const char* msg = "no session captured yet";
        LogLine("[bridge] %s", msg);
        nexuslab_linux_hook_send_reply(req->requestId, -6, msg, static_cast<uint32_t>(strlen(msg)));
        delete req;
        return;
    }
    napi_value callTarget = nullptr;
    napi_value callOwner = nullptr;
    if (g_ssoPairCount.load() >= 1 && g_api.getReferenceValue != nullptr) {
        g_api.getReferenceValue(env, g_ssoPairs[0].ownerRef, &callOwner);
        g_api.getReferenceValue(env, g_ssoPairs[0].fnRef, &callTarget);
        LogLine("[bridge] using sso pair owner=%p fn=%p", reinterpret_cast<void*>(callOwner), reinterpret_cast<void*>(callTarget));
    }
    if (callTarget == nullptr) {
        const int propRc = g_api.getNamedProperty(env, session, "sendSSORequest", &callTarget);
        LogLine("[bridge] sso prop rc=%d fn=%p", propRc, reinterpret_cast<void*>(callTarget));
        if (propRc != 0 || callTarget == nullptr) {
            ReplyWithObjectKeys(env, req->requestId, session);
            delete req;
            return;
        }
        callOwner = session;
    }
    target = callTarget;
    int32_t arity = 2;
    napi_value arityValue = nullptr;
    if (g_api.getNamedProperty(env, target, "length", &arityValue) == 0 && arityValue != nullptr) {
        int32_t parsed = 0;
        if (g_api.getValueInt32(env, arityValue, &parsed) == 0 && parsed >= 1 && parsed <= 3) {
            arity = parsed;
        }
    }
    LogLine("[bridge] target arity=%d", arity);
    napi_value callArgs[3];
    size_t callArgc = 0;
    if (arity >= 1) {
        napi_value cmdValue = nullptr;
        if (g_api.createStringUtf8(env, req->cmd, NAPI_AUTO_LENGTH, &cmdValue) != 0 || cmdValue == nullptr) {
            LogLine("[bridge] cmd string failed");
            nexuslab_linux_hook_send_reply(req->requestId, -3, "", 0);
            delete req;
            return;
        }
        callArgs[callArgc++] = cmdValue;
    }
    if (arity >= 2) {
        napi_value bodyValue = nullptr;
        if (g_api.createBufferCopy != nullptr) {
            g_api.createBufferCopy(env, req->body.size(), req->body.empty() ? "" : req->body.data(), nullptr, &bodyValue);
        }
        callArgs[callArgc++] = bodyValue != nullptr ? bodyValue : undefined;
    }
    if (arity >= 3) {
        callArgs[callArgc++] = undefined;
    }
    if (nexuslab_linux_hook_is_logged_in() == 0) {
        const char* m = "not logged in: wait until QQ completes login";
        LogLine("[bridge] %s", m);
        nexuslab_linux_hook_send_reply(req->requestId, -3, m, static_cast<uint32_t>(strlen(m)));
        delete req;
        return;
    }
    napi_value result = nullptr;
    const int rc = g_api.callFunction(env, callOwner != nullptr ? callOwner : exports, target, callArgc, callArgs, &result);
    LogLine("[bridge] call rc=%d argc=%zu", rc, callArgc);
    if (rc != 0) {
        LogLine("[bridge] call failed rc=%d argc=%zu", rc, callArgc);
        ReplyWithException(env, req->requestId);
        delete req;
        return;
    }
    bool isPromise = false;
    if (g_api.isPromise != nullptr && result != nullptr) {
        g_api.isPromise(env, result, &isPromise);
    }
    if (!isPromise && result != nullptr) {
        napi_value typeProbe = nullptr;
        napi_value thenProbe = nullptr;
        if (g_api.getNamedProperty(env, result, "then", &thenProbe) == 0 && thenProbe != nullptr) {
            int32_t thenType = -1;
            if (g_api.typeOf != nullptr && g_api.typeOf(env, thenProbe, &thenType) == 0 && thenType == 7) {
                isPromise = true;
            }
        }
        (void)typeProbe;
    }
    LogLine("[bridge] isPromise=%d result=%p", isPromise ? 1 : 0, reinterpret_cast<void*>(result));
    if (isPromise) {
        LogLine("[bridge] promise detected, attaching then");
        napi_value thenFn = nullptr;
        napi_value handler = nullptr;
        const int thenRc = g_api.getNamedProperty(env, result, "then", &thenFn);
        LogLine("[bridge] then lookup rc=%d fn=%p", thenRc, reinterpret_cast<void*>(thenFn));
        int fnRc = -1;
        if (thenRc == 0 && thenFn != nullptr) {
            fnRc = g_api.createFunction(env, "nexuslabThen", NAPI_AUTO_LENGTH, &PromiseThenHandler,
                                        reinterpret_cast<void*>(static_cast<uintptr_t>(req->requestId)), &handler);
            LogLine("[bridge] handler create rc=%d handler=%p", fnRc, reinterpret_cast<void*>(handler));
        }
        if (thenRc == 0 && thenFn != nullptr && fnRc == 0 && handler != nullptr) {
            napi_value chained = nullptr;
            const int chainRc = g_api.callFunction(env, result, thenFn, 1, &handler, &chained);
            LogLine("[bridge] then attached rc=%d", chainRc);
        } else {
            LogLine("[bridge] then attach failed");
            nexuslab_linux_hook_send_reply(req->requestId, -5, "", 0);
        }
    } else {
        ReplyWithValue(env, req->requestId, result, 0);
    }
    delete req;
}




CaptureSlot* FindSlotByOriginal(void* original) {
    for (int i = 0; i < g_captureSlots.load(); ++i) {
        if (reinterpret_cast<void*>(g_captureTable[i].original) == original) {
            return &g_captureTable[i];
        }
    }
    return nullptr;
}

std::atomic<int> g_argDumpCount{0};

void DumpCallArgs(napi_env env, napi_callback_info info) {
    if (g_argDumpCount.load() >= 20) {
        return;
    }
    const int seq = g_argDumpCount.fetch_add(1);
    if (g_api.getCbInfo == nullptr || g_api.typeOf == nullptr) {
        return;
    }
    size_t argc = 8;
    napi_value argv[8];
    g_api.getCbInfo(env, info, &argc, argv, nullptr, nullptr);
    LogLine("[args] seq=%d argc=%zu", seq, argc);
    for (size_t i = 0; i < argc && i < 8; ++i) {
        int32_t t = -1;
        g_api.typeOf(env, argv[i], &t);
        if (t == 4) {
            char s[512];
            s[0] = 0;
            size_t n = 0;
            g_api.getValueStringUtf8(env, argv[i], s, sizeof(s) - 1, &n);
            LogLine("[args]   [%zu] string=%s", i, s);
        } else if (t == 3) {
            double d = 0;
            g_api.getValueDoubleFn(env, argv[i], &d);
            LogLine("[args]   [%zu] number=%f", i, d);
        } else if (t == 9) {
            bool b = false;
            g_api.getValueBool(env, argv[i], &b);
            LogLine("[args]   [%zu] boolean=%d", i, b ? 1 : 0);
        } else {
            LogLine("[args]   [%zu] type=%d", i, t);
        }
    }
}
std::atomic<int> g_sessionCallDump{0};
void* g_sessionOrigSend = nullptr;

napi_value SessionSendProxy(napi_env env, napi_callback_info info) {
    size_t argc = 8;
    napi_value argv[8];
    void* data = nullptr;
    g_api.getCbInfo(env, info, &argc, argv, nullptr, &data);
    const int seq = g_sessionCallDump.fetch_add(1);
    if (seq < 30) {
        LogLine("[session] sendSSORequest argc=%zu", argc);
        for (size_t i = 0; i < argc && i < 8; ++i) {
            int32_t t = -1;
            g_api.typeOf(env, argv[i], &t);
            if (t == 4) {
                char s[256];
                s[0] = 0;
                size_t n = 0;
                g_api.getValueStringUtf8(env, argv[i], s, sizeof(s) - 1, &n);
                LogLine("[session]   [%zu] str=%.200s", i, s);
            } else if (t == 3) {
                double d = 0;
                g_api.getValueDoubleFn(env, argv[i], &d);
                LogLine("[session]   [%zu] num=%f", i, d);
            } else if (t == 9) {
                bool b = false;
                g_api.getValueBool(env, argv[i], &b);
                LogLine("[session]   [%zu] bool=%d", i, b ? 1 : 0);
            } else if (t == 5) {
                bool isArr = false;
                g_api.isArray(env, argv[i], &isArr);
                LogLine("[session]   [%zu] object isArray=%d", i, isArr ? 1 : 0);
                napi_value names = nullptr;
                if (g_api.getPropertyNames != nullptr && g_api.getPropertyNames(env, argv[i], &names) == 0 && names != nullptr) {
                    uint32_t len = 0;
                    g_api.getArrayLength(env, names, &len);
                    LogLine("[session]   [%zu] keys=%u", i, len);
                    for (uint32_t k = 0; k < len && k < 12; ++k) {
                        napi_value nm = nullptr;
                        g_api.getElement(env, names, k, &nm);
                        char key[96];
                        key[0] = 0;
                        size_t kn = 0;
                        if (nm != nullptr) {
                            g_api.getValueStringUtf8(env, nm, key, sizeof(key) - 1, &kn);
                        }
                        napi_value val = nullptr;
                        if (nm != nullptr) {
                            g_api.getProperty(env, argv[i], nm, &val);
                        }
                        int32_t vt = -1;
                        if (val != nullptr) {
                            g_api.typeOf(env, val, &vt);
                        }
                        if (vt == 4) {
                            char vs[160];
                            vs[0] = 0;
                            size_t vn = 0;
                            g_api.getValueStringUtf8(env, val, vs, sizeof(vs) - 1, &vn);
                            LogLine("[session]     .%s = str %.120s", key, vs);
                        } else {
                            LogLine("[session]     .%s = type %d", key, vt);
                        }
                    }
                }
            } else {
                LogLine("[session]   [%zu] type=%d", i, t);
            }
        }
    }
    napi_callback orig = reinterpret_cast<napi_callback>(data != nullptr ? data : g_sessionOrigSend);
    if (orig != nullptr) {
        return orig(env, info);
    }
    return nullptr;
}

napi_value ProxyDispatchBySlot(int slotIndex, napi_env env, napi_callback_info info) {
    if (slotIndex < 0 || slotIndex >= kMaxCaptureSlots) {
        return nullptr;
    }
    CaptureSlot& slot = g_captureTable[slotIndex];
    napi_callback original = slot.original;
    if (original == nullptr) {
        return nullptr;
    }
    DumpCallArgs(env, info);
    slot.calls.fetch_add(1);
    LogLine("[proxy] slot#%d batch=%s idx=%zu fn=%p calls=%d",
            slotIndex, slot.batchFirst, slot.index,
            reinterpret_cast<void*>(original), slot.calls.load());
    napi_value out = original(env, info);
    if (slot.name[0] != 0 && g_api.createReference != nullptr) {
        const bool isSession = (strstr(slot.name, "getNTWrapperSession") != nullptr);
        if (isSession && out != nullptr) {
            napi_ref_t fresh = nullptr;
            if (g_api.createReference(env, out, 1, &fresh) == 0 && fresh != nullptr) {
                g_sessionRef = fresh;
                LogLine("[proxy] session captured from %s", slot.name);
                LogLine("[proxy] session captured; sso pair path will be used");
                if (g_msgRef == nullptr && g_api.getNamedProperty != nullptr && g_api.callFunction != nullptr &&
                    g_api.createReference != nullptr) {
                    napi_value getMsg = nullptr;
                    if (g_api.getNamedProperty(env, out, "getMsgService", &getMsg) == 0 && getMsg != nullptr) {
                        int32_t gt = -1;
                        if (g_api.typeOf != nullptr) {
                            g_api.typeOf(env, getMsg, &gt);
                        }
                        if (gt == 7) {
                            napi_value gm = nullptr;
                            const int gmc = g_api.callFunction(env, out, getMsg, 0, nullptr, &gm);
                            int32_t gmt = -1;
                            if (gmc == 0 && gm != nullptr && g_api.typeOf != nullptr) {
                                g_api.typeOf(env, gm, &gmt);
                            }
                            if (gmc == 0 && gm != nullptr && gmt == 6) {
                                napi_ref_t gmRef = nullptr;
                                if (g_api.createReference(env, gm, 1, &gmRef) == 0 && gmRef != nullptr) {
                                    g_msgRef = gmRef;
                                    LogLine("[proxy] auto msgService captured");
                                }
                            } else {
                                LogLine("[proxy] auto msgService call rc=%d type=%d", gmc, gmt);
                            }
                        }
                    }
                }
            }
        }
    }
    return out;
}

template <int N>
napi_value ProxyDispatchN(napi_env env, napi_callback_info info) {
    return ProxyDispatchBySlot(N, env, info);
}

const napi_callback kProxyTable[512] = {
    ProxyDispatchN<0>,
    ProxyDispatchN<1>,
    ProxyDispatchN<2>,
    ProxyDispatchN<3>,
    ProxyDispatchN<4>,
    ProxyDispatchN<5>,
    ProxyDispatchN<6>,
    ProxyDispatchN<7>,
    ProxyDispatchN<8>,
    ProxyDispatchN<9>,
    ProxyDispatchN<10>,
    ProxyDispatchN<11>,
    ProxyDispatchN<12>,
    ProxyDispatchN<13>,
    ProxyDispatchN<14>,
    ProxyDispatchN<15>,
    ProxyDispatchN<16>,
    ProxyDispatchN<17>,
    ProxyDispatchN<18>,
    ProxyDispatchN<19>,
    ProxyDispatchN<20>,
    ProxyDispatchN<21>,
    ProxyDispatchN<22>,
    ProxyDispatchN<23>,
    ProxyDispatchN<24>,
    ProxyDispatchN<25>,
    ProxyDispatchN<26>,
    ProxyDispatchN<27>,
    ProxyDispatchN<28>,
    ProxyDispatchN<29>,
    ProxyDispatchN<30>,
    ProxyDispatchN<31>,
    ProxyDispatchN<32>,
    ProxyDispatchN<33>,
    ProxyDispatchN<34>,
    ProxyDispatchN<35>,
    ProxyDispatchN<36>,
    ProxyDispatchN<37>,
    ProxyDispatchN<38>,
    ProxyDispatchN<39>,
    ProxyDispatchN<40>,
    ProxyDispatchN<41>,
    ProxyDispatchN<42>,
    ProxyDispatchN<43>,
    ProxyDispatchN<44>,
    ProxyDispatchN<45>,
    ProxyDispatchN<46>,
    ProxyDispatchN<47>,
    ProxyDispatchN<48>,
    ProxyDispatchN<49>,
    ProxyDispatchN<50>,
    ProxyDispatchN<51>,
    ProxyDispatchN<52>,
    ProxyDispatchN<53>,
    ProxyDispatchN<54>,
    ProxyDispatchN<55>,
    ProxyDispatchN<56>,
    ProxyDispatchN<57>,
    ProxyDispatchN<58>,
    ProxyDispatchN<59>,
    ProxyDispatchN<60>,
    ProxyDispatchN<61>,
    ProxyDispatchN<62>,
    ProxyDispatchN<63>,
    ProxyDispatchN<64>,
    ProxyDispatchN<65>,
    ProxyDispatchN<66>,
    ProxyDispatchN<67>,
    ProxyDispatchN<68>,
    ProxyDispatchN<69>,
    ProxyDispatchN<70>,
    ProxyDispatchN<71>,
    ProxyDispatchN<72>,
    ProxyDispatchN<73>,
    ProxyDispatchN<74>,
    ProxyDispatchN<75>,
    ProxyDispatchN<76>,
    ProxyDispatchN<77>,
    ProxyDispatchN<78>,
    ProxyDispatchN<79>,
    ProxyDispatchN<80>,
    ProxyDispatchN<81>,
    ProxyDispatchN<82>,
    ProxyDispatchN<83>,
    ProxyDispatchN<84>,
    ProxyDispatchN<85>,
    ProxyDispatchN<86>,
    ProxyDispatchN<87>,
    ProxyDispatchN<88>,
    ProxyDispatchN<89>,
    ProxyDispatchN<90>,
    ProxyDispatchN<91>,
    ProxyDispatchN<92>,
    ProxyDispatchN<93>,
    ProxyDispatchN<94>,
    ProxyDispatchN<95>,
    ProxyDispatchN<96>,
    ProxyDispatchN<97>,
    ProxyDispatchN<98>,
    ProxyDispatchN<99>,
    ProxyDispatchN<100>,
    ProxyDispatchN<101>,
    ProxyDispatchN<102>,
    ProxyDispatchN<103>,
    ProxyDispatchN<104>,
    ProxyDispatchN<105>,
    ProxyDispatchN<106>,
    ProxyDispatchN<107>,
    ProxyDispatchN<108>,
    ProxyDispatchN<109>,
    ProxyDispatchN<110>,
    ProxyDispatchN<111>,
    ProxyDispatchN<112>,
    ProxyDispatchN<113>,
    ProxyDispatchN<114>,
    ProxyDispatchN<115>,
    ProxyDispatchN<116>,
    ProxyDispatchN<117>,
    ProxyDispatchN<118>,
    ProxyDispatchN<119>,
    ProxyDispatchN<120>,
    ProxyDispatchN<121>,
    ProxyDispatchN<122>,
    ProxyDispatchN<123>,
    ProxyDispatchN<124>,
    ProxyDispatchN<125>,
    ProxyDispatchN<126>,
    ProxyDispatchN<127>,
    ProxyDispatchN<128>,
    ProxyDispatchN<129>,
    ProxyDispatchN<130>,
    ProxyDispatchN<131>,
    ProxyDispatchN<132>,
    ProxyDispatchN<133>,
    ProxyDispatchN<134>,
    ProxyDispatchN<135>,
    ProxyDispatchN<136>,
    ProxyDispatchN<137>,
    ProxyDispatchN<138>,
    ProxyDispatchN<139>,
    ProxyDispatchN<140>,
    ProxyDispatchN<141>,
    ProxyDispatchN<142>,
    ProxyDispatchN<143>,
    ProxyDispatchN<144>,
    ProxyDispatchN<145>,
    ProxyDispatchN<146>,
    ProxyDispatchN<147>,
    ProxyDispatchN<148>,
    ProxyDispatchN<149>,
    ProxyDispatchN<150>,
    ProxyDispatchN<151>,
    ProxyDispatchN<152>,
    ProxyDispatchN<153>,
    ProxyDispatchN<154>,
    ProxyDispatchN<155>,
    ProxyDispatchN<156>,
    ProxyDispatchN<157>,
    ProxyDispatchN<158>,
    ProxyDispatchN<159>,
    ProxyDispatchN<160>,
    ProxyDispatchN<161>,
    ProxyDispatchN<162>,
    ProxyDispatchN<163>,
    ProxyDispatchN<164>,
    ProxyDispatchN<165>,
    ProxyDispatchN<166>,
    ProxyDispatchN<167>,
    ProxyDispatchN<168>,
    ProxyDispatchN<169>,
    ProxyDispatchN<170>,
    ProxyDispatchN<171>,
    ProxyDispatchN<172>,
    ProxyDispatchN<173>,
    ProxyDispatchN<174>,
    ProxyDispatchN<175>,
    ProxyDispatchN<176>,
    ProxyDispatchN<177>,
    ProxyDispatchN<178>,
    ProxyDispatchN<179>,
    ProxyDispatchN<180>,
    ProxyDispatchN<181>,
    ProxyDispatchN<182>,
    ProxyDispatchN<183>,
    ProxyDispatchN<184>,
    ProxyDispatchN<185>,
    ProxyDispatchN<186>,
    ProxyDispatchN<187>,
    ProxyDispatchN<188>,
    ProxyDispatchN<189>,
    ProxyDispatchN<190>,
    ProxyDispatchN<191>,
    ProxyDispatchN<192>,
    ProxyDispatchN<193>,
    ProxyDispatchN<194>,
    ProxyDispatchN<195>,
    ProxyDispatchN<196>,
    ProxyDispatchN<197>,
    ProxyDispatchN<198>,
    ProxyDispatchN<199>,
    ProxyDispatchN<200>,
    ProxyDispatchN<201>,
    ProxyDispatchN<202>,
    ProxyDispatchN<203>,
    ProxyDispatchN<204>,
    ProxyDispatchN<205>,
    ProxyDispatchN<206>,
    ProxyDispatchN<207>,
    ProxyDispatchN<208>,
    ProxyDispatchN<209>,
    ProxyDispatchN<210>,
    ProxyDispatchN<211>,
    ProxyDispatchN<212>,
    ProxyDispatchN<213>,
    ProxyDispatchN<214>,
    ProxyDispatchN<215>,
    ProxyDispatchN<216>,
    ProxyDispatchN<217>,
    ProxyDispatchN<218>,
    ProxyDispatchN<219>,
    ProxyDispatchN<220>,
    ProxyDispatchN<221>,
    ProxyDispatchN<222>,
    ProxyDispatchN<223>,
    ProxyDispatchN<224>,
    ProxyDispatchN<225>,
    ProxyDispatchN<226>,
    ProxyDispatchN<227>,
    ProxyDispatchN<228>,
    ProxyDispatchN<229>,
    ProxyDispatchN<230>,
    ProxyDispatchN<231>,
    ProxyDispatchN<232>,
    ProxyDispatchN<233>,
    ProxyDispatchN<234>,
    ProxyDispatchN<235>,
    ProxyDispatchN<236>,
    ProxyDispatchN<237>,
    ProxyDispatchN<238>,
    ProxyDispatchN<239>,
    ProxyDispatchN<240>,
    ProxyDispatchN<241>,
    ProxyDispatchN<242>,
    ProxyDispatchN<243>,
    ProxyDispatchN<244>,
    ProxyDispatchN<245>,
    ProxyDispatchN<246>,
    ProxyDispatchN<247>,
    ProxyDispatchN<248>,
    ProxyDispatchN<249>,
    ProxyDispatchN<250>,
    ProxyDispatchN<251>,
    ProxyDispatchN<252>,
    ProxyDispatchN<253>,
    ProxyDispatchN<254>,
    ProxyDispatchN<255>,
    ProxyDispatchN<256>,
    ProxyDispatchN<257>,
    ProxyDispatchN<258>,
    ProxyDispatchN<259>,
    ProxyDispatchN<260>,
    ProxyDispatchN<261>,
    ProxyDispatchN<262>,
    ProxyDispatchN<263>,
    ProxyDispatchN<264>,
    ProxyDispatchN<265>,
    ProxyDispatchN<266>,
    ProxyDispatchN<267>,
    ProxyDispatchN<268>,
    ProxyDispatchN<269>,
    ProxyDispatchN<270>,
    ProxyDispatchN<271>,
    ProxyDispatchN<272>,
    ProxyDispatchN<273>,
    ProxyDispatchN<274>,
    ProxyDispatchN<275>,
    ProxyDispatchN<276>,
    ProxyDispatchN<277>,
    ProxyDispatchN<278>,
    ProxyDispatchN<279>,
    ProxyDispatchN<280>,
    ProxyDispatchN<281>,
    ProxyDispatchN<282>,
    ProxyDispatchN<283>,
    ProxyDispatchN<284>,
    ProxyDispatchN<285>,
    ProxyDispatchN<286>,
    ProxyDispatchN<287>,
    ProxyDispatchN<288>,
    ProxyDispatchN<289>,
    ProxyDispatchN<290>,
    ProxyDispatchN<291>,
    ProxyDispatchN<292>,
    ProxyDispatchN<293>,
    ProxyDispatchN<294>,
    ProxyDispatchN<295>,
    ProxyDispatchN<296>,
    ProxyDispatchN<297>,
    ProxyDispatchN<298>,
    ProxyDispatchN<299>,
    ProxyDispatchN<300>,
    ProxyDispatchN<301>,
    ProxyDispatchN<302>,
    ProxyDispatchN<303>,
    ProxyDispatchN<304>,
    ProxyDispatchN<305>,
    ProxyDispatchN<306>,
    ProxyDispatchN<307>,
    ProxyDispatchN<308>,
    ProxyDispatchN<309>,
    ProxyDispatchN<310>,
    ProxyDispatchN<311>,
    ProxyDispatchN<312>,
    ProxyDispatchN<313>,
    ProxyDispatchN<314>,
    ProxyDispatchN<315>,
    ProxyDispatchN<316>,
    ProxyDispatchN<317>,
    ProxyDispatchN<318>,
    ProxyDispatchN<319>,
    ProxyDispatchN<320>,
    ProxyDispatchN<321>,
    ProxyDispatchN<322>,
    ProxyDispatchN<323>,
    ProxyDispatchN<324>,
    ProxyDispatchN<325>,
    ProxyDispatchN<326>,
    ProxyDispatchN<327>,
    ProxyDispatchN<328>,
    ProxyDispatchN<329>,
    ProxyDispatchN<330>,
    ProxyDispatchN<331>,
    ProxyDispatchN<332>,
    ProxyDispatchN<333>,
    ProxyDispatchN<334>,
    ProxyDispatchN<335>,
    ProxyDispatchN<336>,
    ProxyDispatchN<337>,
    ProxyDispatchN<338>,
    ProxyDispatchN<339>,
    ProxyDispatchN<340>,
    ProxyDispatchN<341>,
    ProxyDispatchN<342>,
    ProxyDispatchN<343>,
    ProxyDispatchN<344>,
    ProxyDispatchN<345>,
    ProxyDispatchN<346>,
    ProxyDispatchN<347>,
    ProxyDispatchN<348>,
    ProxyDispatchN<349>,
    ProxyDispatchN<350>,
    ProxyDispatchN<351>,
    ProxyDispatchN<352>,
    ProxyDispatchN<353>,
    ProxyDispatchN<354>,
    ProxyDispatchN<355>,
    ProxyDispatchN<356>,
    ProxyDispatchN<357>,
    ProxyDispatchN<358>,
    ProxyDispatchN<359>,
    ProxyDispatchN<360>,
    ProxyDispatchN<361>,
    ProxyDispatchN<362>,
    ProxyDispatchN<363>,
    ProxyDispatchN<364>,
    ProxyDispatchN<365>,
    ProxyDispatchN<366>,
    ProxyDispatchN<367>,
    ProxyDispatchN<368>,
    ProxyDispatchN<369>,
    ProxyDispatchN<370>,
    ProxyDispatchN<371>,
    ProxyDispatchN<372>,
    ProxyDispatchN<373>,
    ProxyDispatchN<374>,
    ProxyDispatchN<375>,
    ProxyDispatchN<376>,
    ProxyDispatchN<377>,
    ProxyDispatchN<378>,
    ProxyDispatchN<379>,
    ProxyDispatchN<380>,
    ProxyDispatchN<381>,
    ProxyDispatchN<382>,
    ProxyDispatchN<383>,
    ProxyDispatchN<384>,
    ProxyDispatchN<385>,
    ProxyDispatchN<386>,
    ProxyDispatchN<387>,
    ProxyDispatchN<388>,
    ProxyDispatchN<389>,
    ProxyDispatchN<390>,
    ProxyDispatchN<391>,
    ProxyDispatchN<392>,
    ProxyDispatchN<393>,
    ProxyDispatchN<394>,
    ProxyDispatchN<395>,
    ProxyDispatchN<396>,
    ProxyDispatchN<397>,
    ProxyDispatchN<398>,
    ProxyDispatchN<399>,
    ProxyDispatchN<400>,
    ProxyDispatchN<401>,
    ProxyDispatchN<402>,
    ProxyDispatchN<403>,
    ProxyDispatchN<404>,
    ProxyDispatchN<405>,
    ProxyDispatchN<406>,
    ProxyDispatchN<407>,
    ProxyDispatchN<408>,
    ProxyDispatchN<409>,
    ProxyDispatchN<410>,
    ProxyDispatchN<411>,
    ProxyDispatchN<412>,
    ProxyDispatchN<413>,
    ProxyDispatchN<414>,
    ProxyDispatchN<415>,
    ProxyDispatchN<416>,
    ProxyDispatchN<417>,
    ProxyDispatchN<418>,
    ProxyDispatchN<419>,
    ProxyDispatchN<420>,
    ProxyDispatchN<421>,
    ProxyDispatchN<422>,
    ProxyDispatchN<423>,
    ProxyDispatchN<424>,
    ProxyDispatchN<425>,
    ProxyDispatchN<426>,
    ProxyDispatchN<427>,
    ProxyDispatchN<428>,
    ProxyDispatchN<429>,
    ProxyDispatchN<430>,
    ProxyDispatchN<431>,
    ProxyDispatchN<432>,
    ProxyDispatchN<433>,
    ProxyDispatchN<434>,
    ProxyDispatchN<435>,
    ProxyDispatchN<436>,
    ProxyDispatchN<437>,
    ProxyDispatchN<438>,
    ProxyDispatchN<439>,
    ProxyDispatchN<440>,
    ProxyDispatchN<441>,
    ProxyDispatchN<442>,
    ProxyDispatchN<443>,
    ProxyDispatchN<444>,
    ProxyDispatchN<445>,
    ProxyDispatchN<446>,
    ProxyDispatchN<447>,
    ProxyDispatchN<448>,
    ProxyDispatchN<449>,
    ProxyDispatchN<450>,
    ProxyDispatchN<451>,
    ProxyDispatchN<452>,
    ProxyDispatchN<453>,
    ProxyDispatchN<454>,
    ProxyDispatchN<455>,
    ProxyDispatchN<456>,
    ProxyDispatchN<457>,
    ProxyDispatchN<458>,
    ProxyDispatchN<459>,
    ProxyDispatchN<460>,
    ProxyDispatchN<461>,
    ProxyDispatchN<462>,
    ProxyDispatchN<463>,
    ProxyDispatchN<464>,
    ProxyDispatchN<465>,
    ProxyDispatchN<466>,
    ProxyDispatchN<467>,
    ProxyDispatchN<468>,
    ProxyDispatchN<469>,
    ProxyDispatchN<470>,
    ProxyDispatchN<471>,
    ProxyDispatchN<472>,
    ProxyDispatchN<473>,
    ProxyDispatchN<474>,
    ProxyDispatchN<475>,
    ProxyDispatchN<476>,
    ProxyDispatchN<477>,
    ProxyDispatchN<478>,
    ProxyDispatchN<479>,
    ProxyDispatchN<480>,
    ProxyDispatchN<481>,
    ProxyDispatchN<482>,
    ProxyDispatchN<483>,
    ProxyDispatchN<484>,
    ProxyDispatchN<485>,
    ProxyDispatchN<486>,
    ProxyDispatchN<487>,
    ProxyDispatchN<488>,
    ProxyDispatchN<489>,
    ProxyDispatchN<490>,
    ProxyDispatchN<491>,
    ProxyDispatchN<492>,
    ProxyDispatchN<493>,
    ProxyDispatchN<494>,
    ProxyDispatchN<495>,
    ProxyDispatchN<496>,
    ProxyDispatchN<497>,
    ProxyDispatchN<498>,
    ProxyDispatchN<499>,
    ProxyDispatchN<500>,
    ProxyDispatchN<501>,
    ProxyDispatchN<502>,
    ProxyDispatchN<503>,
    ProxyDispatchN<504>,
    ProxyDispatchN<505>,
    ProxyDispatchN<506>,
    ProxyDispatchN<507>,
    ProxyDispatchN<508>,
    ProxyDispatchN<509>,
    ProxyDispatchN<510>,
    ProxyDispatchN<511>
};


int HookedDefineProperties(napi_env env, napi_value object, size_t count,
                           const napi_property_descriptor* descriptors) {
    if (g_origDefineProperties == nullptr) {
        return 1;
    }
    {
        static std::atomic<int> s_defLog{0};
        if (s_defLog.fetch_add(1) < 20) {
            LogLine("[defprops] enter count=%zu orig=%p", count,
                    reinterpret_cast<void*>(g_origDefineProperties));
        }
    }
    if (count >= 1 && count < 512 && descriptors != nullptr) {
        const char* first = descriptors[0].utf8name;
        LogLine("[napi-hook] batch count=%zu first=%s",
                count, (first != nullptr && reinterpret_cast<uintptr_t>(first) > 0x10000) ? first : "(napi_value)");
        if (g_exportsRef == nullptr && g_api.createReference != nullptr && g_api.createThreadsafe != nullptr && g_api.getUndefined != nullptr) {
            napi_ref_t ref = nullptr;
            if (g_api.createReference(env, object, 1, &ref) == 0 && ref != nullptr) {
                g_exportsRef = ref;
                napi_value undefined = nullptr;
                g_api.getUndefined(env, &undefined);
                napi_value jsFn = nullptr;
                g_api.createFunction(env, "nexuslabBridge", NAPI_AUTO_LENGTH, &NewBridgeJsCallback, nullptr, &jsFn);
                napi_threadsafe_function tsfn = nullptr;
                int rc = -1;
                if (jsFn != nullptr) {
                    napi_value resName = nullptr;
                    g_api.createStringUtf8(env, "nexuslab-bridge", NAPI_AUTO_LENGTH, &resName);
                    rc = g_api.createThreadsafe(env, jsFn, (napi_value)nullptr, resName, (size_t)0, (size_t)4, (void*)nullptr, (void*)nullptr, (void*)nullptr, &BridgeCallJs, &tsfn);
                }
                LogLine("[bridge] tsfn create rc=%d tsfn=%p", rc, reinterpret_cast<void*>(tsfn));
                if (rc == 0 && tsfn != nullptr) {
                    g_sendTsfn.store(tsfn);
                    g_bridgeAlive.store(true);
                    std::atexit(&ShutdownTsfn);
                }
            } else {
                LogLine("[bridge] reference create failed");
            }
        }
        if (g_captureSlots.load() < kMaxCaptureSlots) {
            napi_property_descriptor* writable = const_cast<napi_property_descriptor*>(descriptors);
            for (size_t i = 0; i < count && g_captureSlots.load() < kMaxCaptureSlots; ++i) {
                if (writable[i].method == nullptr) {
                    continue;
                }
                CaptureSlot& slot = g_captureTable[g_captureSlots.load()];
                slot.original = writable[i].method;
                slot.userData = writable[i].data;
                slot.batchFirst = (first != nullptr && reinterpret_cast<uintptr_t>(first) > 0x10000) ? first : "";
                slot.index = i;
                slot.name[0] = 0;
                if (writable[i].utf8name != nullptr) {
                    snprintf(slot.name, sizeof(slot.name), "%s", writable[i].utf8name);
                }
                writable[i].method = g_captureSlots.load() < 512 ? kProxyTable[g_captureSlots.load()] : writable[i].method;
                g_captureSlots.fetch_add(1);
            }
            LogLine("[napi-hook] captured %d proxies so far", g_captureSlots.load());
        }
    }
    return g_origDefineProperties(env, object, count, descriptors);
}

int HookedCreateFunction(napi_env env, const char* utf8name, size_t length,
                         napi_callback callback, void* data, napi_value* result) {
    if (g_origCreateFunction == nullptr) {
        return 1;
    }
    {
        static std::atomic<int> s_cfLog{0};
        if (s_cfLog.fetch_add(1) < 20) {
            LogLine("[createfn] enter name=%.60s len=%zu", utf8name != nullptr ? utf8name : "(null)", length);
        }
    }
    if (utf8name != nullptr && IsInterestingName(utf8name, length)) {
        std::lock_guard<std::mutex> guard(g_nameMutex);
        CapturedTarget target;
        target.name.assign(utf8name, length);
        target.original = callback;
        g_captured.push_back(target);
        g_hookedCount.fetch_add(1);
        LogLine("[napi-hook] captured %.*s callback=%p data=%p",
                static_cast<int>(length), utf8name,
                reinterpret_cast<void*>(callback), data);
    }
    return g_origCreateFunction(env, utf8name, length, callback, data, result);
}
static void* (*g_realDlsymForModules)(void*, const char*) = nullptr;
static void* HookedModuleDlsym(void* handle, const char* name) {
    if (name != nullptr) {
        if (strcmp(name, "napi_create_function") == 0) return reinterpret_cast<void*>(&HookedCreateFunction);
        if (strcmp(name, "napi_define_properties") == 0) return reinterpret_cast<void*>(&HookedDefineProperties);
        if (strcmp(name, "napi_call_function") == 0) return reinterpret_cast<void*>(&HookedCallFunction);
        if (strcmp(name, "napi_set_named_property") == 0) return reinterpret_cast<void*>(&HookedSetNamedProperty);
        if (strcmp(name, "napi_create_string_utf8") == 0) return reinterpret_cast<void*>(&HookedCreateStringUtf8);
        if (strcmp(name, "napi_coerce_to_string") == 0) return reinterpret_cast<void*>(&HookedCoerceToString);
        if (strcmp(name, "napi_get_value_string_utf8") == 0) return reinterpret_cast<void*>(&HookedGetValueStringUtf8);
    }
    if (g_realDlsymForModules == nullptr) {
        return nullptr;
    }
    return g_realDlsymForModules(handle, name);
}

}  // namespace

struct GotHookBinding {
    const char* symbol;
    void* replacement;
};
static GotHookBinding g_gotHooks[] = {
    { "napi_call_function", reinterpret_cast<void*>(&HookedCallFunction) },
    { "napi_create_function", reinterpret_cast<void*>(&HookedCreateFunction) },
    { "napi_define_properties", reinterpret_cast<void*>(&HookedDefineProperties) },
    { "napi_set_named_property", reinterpret_cast<void*>(&HookedSetNamedProperty) },
    { "napi_create_string_utf8", reinterpret_cast<void*>(&HookedCreateStringUtf8) },
    { "napi_coerce_to_string", reinterpret_cast<void*>(&HookedCoerceToString) },
    { "napi_get_value_string_utf8", reinterpret_cast<void*>(&HookedGetValueStringUtf8) },
};
static int g_gotPatchTotal = 0;
static int PageProtForAddress(uintptr_t addr) {
    FILE* f = ::fopen("/proc/self/maps", "r");
    if (f == nullptr) {
        return -1;
    }
    char line[512];
    int prot = -1;
    while (::fgets(line, sizeof(line), f) != nullptr) {
        unsigned long start = 0;
        unsigned long end = 0;
        char perms[8] = {0};
        if (::sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) {
            continue;
        }
        if (addr >= start && addr < end) {
            prot = 0;
            if (perms[0] == 'r') prot |= PROT_READ;
            if (perms[1] == 'w') prot |= PROT_WRITE;
            if (perms[2] == 'x') prot |= PROT_EXEC;
            break;
        }
    }
    ::fclose(f);
    return prot;
}
static void WritePtrSlot(uintptr_t slot, uintptr_t value) {
    const uintptr_t page = slot & ~static_cast<uintptr_t>(4095);
    const int origProt = PageProtForAddress(page);
    if (origProt < 0 || (origProt & PROT_WRITE) == 0) {
        ::mprotect(reinterpret_cast<void*>(page), 4096,
                   (origProt < 0 ? PROT_READ : origProt) | PROT_WRITE);
    }
    *reinterpret_cast<uintptr_t*>(slot) = value;
    if (origProt >= 0) {
        ::mprotect(reinterpret_cast<void*>(page), 4096, origProt);
    }
}
struct GotPatchCtx {
    int patched;
    const char* needle;
};
static int PatchGotCallback(struct dl_phdr_info* info, size_t, void* data) {
    GotPatchCtx* ctx = static_cast<GotPatchCtx*>(data);
    if (ctx->needle != nullptr &&
        (info->dlpi_name == nullptr || strstr(info->dlpi_name, ctx->needle) == nullptr)) {
        return 0;
    }
    uintptr_t dynAddr = 0;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dynAddr = static_cast<uintptr_t>(info->dlpi_addr) + info->dlpi_phdr[i].p_vaddr;
            break;
        }
    }
    if (dynAddr == 0) {
        return 0;
    }
    const Elf64_Dyn* dyn = reinterpret_cast<const Elf64_Dyn*>(dynAddr);
    uintptr_t jmprel = 0;
    uintptr_t symtab = 0;
    uintptr_t strtab = 0;
    size_t pltrelsz = 0;
    size_t syment = sizeof(Elf64_Sym);
    for (int i = 0; i < 160; ++i) {
        if (dyn[i].d_tag == DT_NULL) break;
        if (dyn[i].d_tag == DT_JMPREL) jmprel = dyn[i].d_un.d_ptr;
        else if (dyn[i].d_tag == DT_PLTRELSZ) pltrelsz = dyn[i].d_un.d_val;
        else if (dyn[i].d_tag == DT_SYMTAB) symtab = dyn[i].d_un.d_ptr;
        else if (dyn[i].d_tag == DT_STRTAB) strtab = dyn[i].d_un.d_ptr;
        else if (dyn[i].d_tag == DT_SYMENT) syment = dyn[i].d_un.d_val;
    }
    if (jmprel == 0 || symtab == 0 || strtab == 0 || syment == 0 || pltrelsz == 0) {
        return 0;
    }
    for (size_t off = 0; off + sizeof(Elf64_Rela) <= pltrelsz; off += sizeof(Elf64_Rela)) {
        const Elf64_Rela* r = reinterpret_cast<const Elf64_Rela*>(jmprel + off);
        if ((r->r_info & 0xffffffffu) != 7) continue;
        const Elf64_Sym* s = reinterpret_cast<const Elf64_Sym*>(symtab + (r->r_info >> 32) * syment);
        const char* name = reinterpret_cast<const char*>(strtab + s->st_name);
        if (strcmp(name, "dlsym") == 0 && info->dlpi_name != nullptr &&
            strstr(info->dlpi_name, ".node") != nullptr) {
            const uintptr_t dslot = static_cast<uintptr_t>(info->dlpi_addr) + r->r_offset;
            if (*reinterpret_cast<uintptr_t*>(dslot) != reinterpret_cast<uintptr_t>(&HookedModuleDlsym)) {
                WritePtrSlot(dslot, reinterpret_cast<uintptr_t>(&HookedModuleDlsym));
                LogLine("[got] patched dlsym in %s", info->dlpi_name);
            }
            continue;
        }
        for (const GotHookBinding& b : g_gotHooks) {
            if (strcmp(name, b.symbol) != 0) continue;
            const uintptr_t slot = static_cast<uintptr_t>(info->dlpi_addr) + r->r_offset;
            if (*reinterpret_cast<uintptr_t*>(slot) == reinterpret_cast<uintptr_t>(b.replacement)) {
                continue;
            }
            WritePtrSlot(slot, reinterpret_cast<uintptr_t>(b.replacement));
            ctx->patched++;
            g_gotPatchTotal++;
            LogLine("[got] patched %s in %s", b.symbol,
                    info->dlpi_name != nullptr ? info->dlpi_name : "?");
        }
    }
    return 0;
}
static int PatchAllGotSlots() {
    GotPatchCtx ctx{ 0, nullptr };
    dl_iterate_phdr(PatchGotCallback, &ctx);
    return ctx.patched;
}
static int PatchGotForModule(const char* needle) {
    GotPatchCtx ctx{ 0, needle };
    dl_iterate_phdr(PatchGotCallback, &ctx);
    return ctx.patched;
}
static std::atomic<bool> g_gotHooksReady{false};
typedef void* (*DlopenFn)(const char*, int);
static DlopenFn g_realDlopen = nullptr;
extern "C" void* dlopen(const char* filename, int flags) {
    if (g_realDlopen == nullptr) {
        g_realDlopen = reinterpret_cast<DlopenFn>(dlvsym(RTLD_NEXT, "dlopen", "GLIBC_2.34"));
        if (g_realDlopen == nullptr) {
            g_realDlopen = reinterpret_cast<DlopenFn>(dlvsym(RTLD_NEXT, "dlopen", "GLIBC_2.2.5"));
        }
        if (g_realDlopen == nullptr) {
            g_realDlopen = reinterpret_cast<DlopenFn>(dlsym(RTLD_NEXT, "dlopen"));
        }
    }
    if (g_realDlopen == nullptr) {
        return nullptr;
    }
    void* handle = g_realDlopen(filename, flags);
    if (handle != nullptr && filename != nullptr && strstr(filename, ".node") != nullptr &&
        g_gotHooksReady.load()) {
        int patched = PatchGotForModule(filename);
        if (patched == 0) {
            const char* base = strrchr(filename, '/');
            base = base != nullptr ? base + 1 : filename;
            patched = PatchGotForModule(base);
        }
        if (patched > 0) {
            LogLine("[got] dlopen patched %d slots for %s", patched, filename);
        }
    }
    return handle;
}
void* GotRepatchThread(void*) {
    for (int i = 0; i < 240; ++i) {
        ::usleep(250000);
        const int patched = PatchAllGotSlots();
        if (patched > 0) {
            LogLine("[got] late patched %d slots (total=%d)", patched, g_gotPatchTotal);
        }
    }
    return nullptr;
}
void InstallNapiHooksLocked() {
    if (!LoadNapiApi()) {
        LogLine("[napi-hook] LoadNapiApi failed");
        return;
    }
    LogLine("[napi-hook] napi api resolved; createFunction=%p",
            reinterpret_cast<void*>(g_api.createFunction));
    if (g_origCallFunction == nullptr && g_api.callFunction != nullptr) {
        g_origCallFunction = g_api.callFunction;
    }
    if (g_origCreateFunction == nullptr && g_api.createFunction != nullptr) {
        g_origCreateFunction = g_api.createFunction;
    }
    if (g_origDefineProperties == nullptr && g_api.defineProperties != nullptr) {
        g_origDefineProperties = g_api.defineProperties;
    }
    if (g_origSetNamedProperty == nullptr && g_api.setNamedProperty != nullptr) {
        g_origSetNamedProperty = g_api.setNamedProperty;
    }
    if (g_origCreateStringUtf8 == nullptr && g_api.createStringUtf8 != nullptr) {
        g_origCreateStringUtf8 = g_api.createStringUtf8;
    }
    if (g_origCoerceToString == nullptr) {
        g_origCoerceToString = g_api.coerceToString;
    }
    if (g_origGetValueStringUtf8 == nullptr) {
        g_origGetValueStringUtf8 = g_api.getValueStringUtf8;
    }
    if (g_createStringLatin1 == nullptr) {
        g_createStringLatin1 = reinterpret_cast<CreateStringLatin1Fn>(dlsym(RTLD_DEFAULT, "napi_create_string_latin1"));
    }
    if (g_getValueStringLatin1 == nullptr) {
        g_getValueStringLatin1 = reinterpret_cast<GetValueStringLatin1Fn>(dlsym(RTLD_DEFAULT, "napi_get_value_string_latin1"));
    }
    if (g_realDlsymForModules == nullptr) {
        g_realDlsymForModules = reinterpret_cast<void* (*)(void*, const char*)>(dlsym(RTLD_DEFAULT, "dlsym"));
    }
    const int patched = PatchAllGotSlots();
    LogLine("[got] initial patched %d slots (total=%d)", patched, g_gotPatchTotal);
    g_gotHooksReady.store(true);
    if (g_api.defineProperties != nullptr) {
        void* defTramp = nullptr;
        if (nexuslab_inline::Install(reinterpret_cast<void*>(g_api.defineProperties),
                                     reinterpret_cast<void*>(&HookedDefineProperties), &defTramp)) {
            g_origDefineProperties = reinterpret_cast<DefinePropertiesFn>(defTramp);
            LogLine("[inline-fallback] napi_define_properties inline hooked; trampoline=%p", defTramp);
        } else {
            LogLine("[inline-fallback] napi_define_properties inline FAILED");
        }
    }
}
void ShutdownNapiHooks() {
    nexuslab_inline::RemoveAll();
}

int HookedFunctionCount() {
    return g_hookedCount.load();
}


void* DeferredInstallThread(void*) {
    long delayUs = 150000;
    const char* delayEnv = ::getenv("NEXUSLAB_HOOK_DELAY_MS");
    if (delayEnv != nullptr && *delayEnv != 0) {
        delayUs = ::strtol(delayEnv, nullptr, 10) * 1000;
        if (delayUs < 0) {
            delayUs = 0;
        }
    }
    if (delayUs > 0) {
        ::usleep(static_cast<useconds_t>(delayUs));
    }
    InstallNapiHooksLocked();
    pthread_t repatchThread;
    if (::pthread_create(&repatchThread, nullptr, GotRepatchThread, nullptr) == 0) {
        ::pthread_detach(repatchThread);
    }
    const char* dir = ::getenv("NEXUSLAB_RUNTIME_DIR");
    if (dir == nullptr || *dir == 0) {
        dir = "/run/user/0/nexuslab";
    }
    nexuslab_linux_hook_start_dynamic(dir);
    return nullptr;
}

void InstallNapiHooks() {
    pthread_t thread;
    const int rc = ::pthread_create(&thread, nullptr, DeferredInstallThread, nullptr);
    if (rc != 0) {
        InstallNapiHooksLocked();
        return;
    }
    ::pthread_detach(thread);
}


extern "C" int nexuslab_napi_bridge_available() {
    return g_sendTsfn.load() != nullptr ? 1 : 0;
}

extern "C" int nexuslab_napi_bridge_post(uint32_t requestId, const char* cmd, const void* body, uint32_t bodyLen) {
    napi_threadsafe_function tsfn = g_sendTsfn.load();
    if (tsfn == nullptr || cmd == nullptr) {
        return 0;
    }
    SendBridgeRequest* req = new(std::nothrow) SendBridgeRequest();
    if (req == nullptr) {
        return 0;
    }
    req->requestId = requestId;
    std::snprintf(req->cmd, sizeof(req->cmd), "%s", cmd);
    if (body != nullptr && bodyLen > 0) {
        req->body.assign(static_cast<const char*>(body), bodyLen);
    }
    if (g_api.callThreadsafe == nullptr) {
        LogLine("[bridge] callThreadsafe api missing");
        delete req;
        return 0;
    }
    const int callRc = g_api.callThreadsafe(tsfn, req, 0);
    LogLine("[bridge] callThreadsafe rc=%d", callRc);
    if (callRc != 0) {
        delete req;
        return 0;
    }
    return 1;
}

extern "C" void* nexuslab_napi_get_send_tsfn() {
    return reinterpret_cast<void*>(g_sendTsfn.load());
}

}  // namespace nexuslab_napi
