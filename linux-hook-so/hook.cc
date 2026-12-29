#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <elf.h>
#include <string>
#include <vector>
#include <deque>
#include <condition_variable>
#include <chrono>
#include <thread>
#include <mutex>
#include <atomic>
#include <unistd.h>
#include <dirent.h>
#include <ctime>
#include <sys/socket.h>
#include <signal.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include "napi_hook.h"
#include "inline_hook.h"
extern "C" {
int nexuslab_napi_bridge_available();
int nexuslab_napi_bridge_post(uint32_t requestId, const char* cmd, const void* body, uint32_t bodyLen);
}
extern "C" int nexuslab_linux_hook_send_reply(uint32_t requestId, int32_t status, const void* body, uint32_t bodyLen);
extern "C" {
int nexuslab_napi_bridge_available();
int nexuslab_napi_bridge_post(uint32_t requestId, const char* cmd, const void* body, uint32_t bodyLen);
}
int nexuslab_linux_hook_send_reply(uint32_t requestId, int32_t status, const void* body, uint32_t bodyLen);

namespace {

constexpr uint32_t kPipeMagic = 0x31504851u;
constexpr uint16_t kPipeVersion = 1;
constexpr size_t kHeaderSize = 40;
constexpr size_t kMaxCmd = 4096;
constexpr size_t kMaxBody = 16u * 1024u * 1024u;
constexpr const char* kBackendVersion = "nexuslab-linux-hook/2.0.0";

struct PipeHeader {
    uint8_t magic[4];
    uint16_t version;
    uint16_t op;
    int32_t status;
    uint32_t flags;
    uint32_t requestId;
    uint64_t value0;
    uint32_t cmdLength;
    uint32_t bodyLength;
    uint32_t msgLength;
    uint32_t reserved;
};

char g_controlPath[108] = {0};
char g_recvPath[108] = {0};
std::atomic<bool> g_loaded{false};
std::atomic<bool> g_stopping{false};
char g_bootRuntimeDir[256] = {0};
std::thread g_controlThread;
std::thread g_recvThread;

bool WriteAll(int fd, const void* buf, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::send(fd, p + done, len - done, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK) {
            n = ::write(fd, p + done, len - done);
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            return false;
        }
        done += static_cast<size_t>(n);
    }
    return true;
}


typedef void* (*DlsymFn)(void*, const char*);
static DlsymFn g_realDlsymImpl = nullptr;

static void DlsymLogWrite(const char* name) {
    if (name == nullptr) {
        return;
    }
    const int fd = ::open("/tmp/nexuslab-dlsym.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd < 0) {
        return;
    }
    ::write(fd, name, std::strlen(name));
    ::write(fd, "\n", 1);
    ::close(fd);
}

static void* HookedDlsym(void* handle, const char* name) {
    DlsymLogWrite(name);
    if (g_realDlsymImpl == nullptr) {
        void* p = dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.2.5");
        if (p == nullptr) {
            p = dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.34");
        }
        g_realDlsymImpl = reinterpret_cast<DlsymFn>(p);
    }
    if (g_realDlsymImpl == nullptr) {
        return nullptr;
    }
    return g_realDlsymImpl(handle, name);
}

struct SnowGoth {
    uintptr_t base;
    Elf64_Dyn* dynamic;
};

static int FindSnowluma(struct dl_phdr_info* info, size_t, void* data) {
    SnowGoth* out = static_cast<SnowGoth*>(data);
    if (info->dlpi_name != nullptr && strstr(info->dlpi_name, "snowluma") != nullptr) {
        out->base = static_cast<uintptr_t>(info->dlpi_addr);
        for (int i = 0; i < info->dlpi_phnum; ++i) {
            const Elf64_Phdr& ph = info->dlpi_phdr[i];
            if (ph.p_type == PT_DYNAMIC) {
                out->dynamic = reinterpret_cast<Elf64_Dyn*>(out->base + ph.p_vaddr);
                return 1;
            }
        }
    }
    return 0;
}

static void PatchSnowlumaDlsymGOT() {
    SnowGoth g{0, nullptr};
    dl_iterate_phdr(FindSnowluma, &g);
    if (g.dynamic == nullptr) {
        DlsymLogWrite("PATCH-no-snowluma");
        return;
    }
    uintptr_t symtab = 0, strtab = 0, jmprel = 0, pltrelsz = 0;
    for (Elf64_Dyn* d = g.dynamic; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == DT_SYMTAB) symtab = static_cast<uintptr_t>(d->d_un.d_ptr);
        else if (d->d_tag == DT_STRTAB) strtab = static_cast<uintptr_t>(d->d_un.d_ptr);
        else if (d->d_tag == DT_JMPREL) jmprel = static_cast<uintptr_t>(d->d_un.d_ptr);
        else if (d->d_tag == DT_PLTRELSZ) pltrelsz = static_cast<uintptr_t>(d->d_un.d_val);
    }
    if (symtab < g.base) symtab += g.base;
    if (strtab < g.base) strtab += g.base;
    if (jmprel < g.base) jmprel += g.base;
    if (symtab == 0 || strtab == 0 || jmprel == 0 || pltrelsz == 0) {
        DlsymLogWrite("PATCH-no-tables");
        return;
    }
    const size_t count = pltrelsz / sizeof(Elf64_Rela);
    const Elf64_Rela* rel = reinterpret_cast<const Elf64_Rela*>(jmprel);
    const Elf64_Sym* syms = reinterpret_cast<const Elf64_Sym*>(symtab);
    const char* strs = reinterpret_cast<const char*>(strtab);
    for (size_t i = 0; i < count; ++i) {
        const uint32_t symIdx = static_cast<uint32_t>(rel[i].r_info >> 32);
        const char* nm = strs + syms[symIdx].st_name;
        if (strcmp(nm, "dlsym") == 0) {
            void** slot = reinterpret_cast<void**>(g.base + rel[i].r_offset);
            const uintptr_t page = reinterpret_cast<uintptr_t>(slot) & ~static_cast<uintptr_t>(0xfff);
            mprotect(reinterpret_cast<void*>(page), 0x1000, PROT_READ | PROT_WRITE);
            *slot = reinterpret_cast<void*>(&HookedDlsym);
            DlsymLogWrite("PATCH-got-ok");
            return;
        }
    }
    DlsymLogWrite("PATCH-no-dlsym-slot");
}

__attribute__((constructor)) static void NexusLabPatchDlsym() {
    PatchSnowlumaDlsymGOT();
}

__attribute__((constructor)) static void NexusLabIgnoreSigpipe() {
    ::signal(SIGPIPE, SIG_IGN);
}
extern "C" char** environ;
__attribute__((constructor)) static void NexusLabScrubPreloadEnv() {
    char** env = environ;
    if (env == nullptr) {
        return;
    }
    for (char** p = env; *p != nullptr; ++p) {
        if (std::strncmp(*p, "LD_PRELOAD=", 11) == 0) {
            const size_t len = std::strlen(*p);
            std::memset(*p, ' ', len);
            break;
        }
    }
}

bool ReadAll(int fd, void* buf, size_t len) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        ssize_t n = ::read(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

void BuildHeader(uint8_t* out, uint16_t op, int32_t status, uint32_t flags,
                 uint32_t requestId, uint64_t value0,
                 uint32_t cmdLen, uint32_t bodyLen, uint32_t msgLen) {
    std::memset(out, 0, kHeaderSize);
    out[0] = 0x51; out[1] = 0x48; out[2] = 0x50; out[3] = 0x31;
    std::memcpy(out + 4, &kPipeVersion, 2);
    std::memcpy(out + 6, &op, 2);
    std::memcpy(out + 8, &requestId, 4);
    std::memcpy(out + 12, &status, 4);
    std::memcpy(out + 16, &flags, 4);
    std::memcpy(out + 20, &cmdLen, 4);
    std::memcpy(out + 24, &msgLen, 4);
    std::memcpy(out + 28, &bodyLen, 4);
    std::memcpy(out + 32, &value0, 8);
}

int MakeListener(const char* path) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    ::unlink(path);
    if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        if (getenv("NEXUSLAB_HOOK_DEBUG") != nullptr) {
            std::fprintf(stderr, "[hook] bind failed path=%s errno=%d\n", path, errno);
        }
        ::close(fd);
        return -1;
    }
    ::chmod(path, 0600);
    if (::listen(fd, 4) < 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool SendHello(int fd, const char* name, uint32_t pid) {
    uint8_t buf[kHeaderSize + 64];
    BuildHeader(buf, 1, 0, 0, 0, pid, 0, static_cast<uint32_t>(std::strlen(name)), 0);
    std::memcpy(buf + kHeaderSize, name, std::strlen(name));
    return WriteAll(fd, buf, kHeaderSize + std::strlen(name));
}

struct LoginSnapshot {
    bool loggedIn;
    unsigned long long uin;
    char text[24];
};

LoginSnapshot DetectLoginState() {
    LoginSnapshot snap;
    snap.loggedIn = false;
    snap.uin = 0;
    snap.text[0] = 0;

    const char* home = ::getenv("HOME");
    std::string root = std::string(home && *home ? home : "/root") + "/.config/QQ/Partitions";
    DIR* dir = ::opendir(root.c_str());
    if (dir == nullptr) {
        return snap;
    }

    unsigned long long bestUin = 0;
    long long bestMtime = -1;
    struct dirent* entry = nullptr;
    while ((entry = ::readdir(dir)) != nullptr) {
        const char* name = entry->d_name;
        if (std::strncmp(name, "qqnt_", 5) != 0) {
            continue;
        }
        const char* digits = name + 5;
        size_t length = std::strlen(digits);
        if (length < 5 || length > 12) {
            continue;
        }
        bool numeric = true;
        for (size_t i = 0; i < length; ++i) {
            if (digits[i] < '0' || digits[i] > '9') {
                numeric = false;
                break;
            }
        }
        if (!numeric) {
            continue;
        }
        std::string full = root + "/" + name;
        struct stat info;
        if (::stat(full.c_str(), &info) != 0) {
            continue;
        }
        if (static_cast<long long>(info.st_mtime) > bestMtime) {
            bestMtime = static_cast<long long>(info.st_mtime);
            bestUin = std::strtoull(digits, nullptr, 10);
        }
    }
    ::closedir(dir);

    if (bestUin != 0) {
        snap.loggedIn = true;
        snap.uin = bestUin;
        std::snprintf(snap.text, sizeof(snap.text), "%llu", bestUin);
    }
    return snap;
}

extern "C" int nexuslab_linux_hook_is_logged_in(void) {
    LoginSnapshot snap = DetectLoginState();
    return snap.loggedIn ? 1 : 0;
}

void ReplyLoginState(int fd, uint32_t requestId) {
    LoginSnapshot snap = DetectLoginState();
    size_t textLength = snap.loggedIn ? std::strlen(snap.text) : 0;
    uint8_t out[kHeaderSize + 32];
    BuildHeader(out,
                7,
                snap.loggedIn ? 1 : 0,
                snap.loggedIn ? 4u : 0u,
                requestId,
                snap.loggedIn ? snap.uin : 0,
                0,
                0,
                static_cast<uint32_t>(textLength));
    if (textLength > 0) {
        std::memcpy(out + kHeaderSize, snap.text, textLength);
    }
    WriteAll(fd, out, kHeaderSize + textLength);
}

unsigned long long MonotonicMs() {
    struct timespec ts;
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<unsigned long long>(ts.tv_sec) * 1000ull +
           static_cast<unsigned long long>(ts.tv_nsec) / 1000000ull;
}


struct SendRequest {
    std::string cmd;
    std::string body;
    uint32_t requestId;
    uint32_t flags;
};

std::mutex g_sendMutex;
std::condition_variable g_sendCv;
std::deque<SendRequest> g_sendQueue;
std::atomic<bool> g_senderReady{false};

bool PostSendRequest(const SendRequest& req) {
    {
        std::lock_guard<std::mutex> guard(g_sendMutex);
        if (g_sendQueue.size() >= 64) {
            return false;
        }
        g_sendQueue.push_back(req);
    }
    g_sendCv.notify_one();
    return true;
}

bool TakeSendRequest(SendRequest* out, int timeoutMs) {
    std::unique_lock<std::mutex> lock(g_sendMutex);
    if (!g_sendCv.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                            []() { return !g_sendQueue.empty() || g_stopping.load(); })) {
        return false;
    }
    if (g_sendQueue.empty()) {
        return false;
    }
    *out = g_sendQueue.front();
    g_sendQueue.pop_front();
    return true;
}


std::atomic<int> g_controlFd{-1};
std::atomic<int> g_recvFd{-1};
std::mutex g_replyRouteMutex;
struct ReplyRoute { uint32_t id; int fd; };
ReplyRoute g_replyRoutes[64];
int g_replyRouteCount = 0;
void RememberReplyRoute(uint32_t id, int fd) {
    std::lock_guard<std::mutex> lock(g_replyRouteMutex);
    for (int i = 0; i < g_replyRouteCount; ++i) {
        if (g_replyRoutes[i].id == id) {
            g_replyRoutes[i].fd = fd;
            return;
        }
    }
    if (g_replyRouteCount < 64) {
        g_replyRoutes[g_replyRouteCount].id = id;
        g_replyRoutes[g_replyRouteCount].fd = fd;
        g_replyRouteCount++;
    } else {
        const int slot = static_cast<int>(id % 64u);
        g_replyRoutes[slot].id = id;
        g_replyRoutes[slot].fd = fd;
    }
}
int FindReplyFd(uint32_t id) {
    std::lock_guard<std::mutex> lock(g_replyRouteMutex);
    for (int i = 0; i < g_replyRouteCount; ++i) {
        if (g_replyRoutes[i].id == id) {
            return g_replyRoutes[i].fd;
        }
    }
    return -1;
}
extern "C" int nexuslab_linux_hook_send_reply(uint32_t requestId, int32_t status, const void* body, uint32_t bodyLen) {
    int fd = FindReplyFd(requestId);
    if (fd < 0) {
        fd = g_controlFd.load();
    }
    if (fd < 0) {
        return 0;
    }
    const uint32_t boundedLen = bodyLen > kMaxBody ? kMaxBody : bodyLen;
    std::vector<uint8_t> out(kHeaderSize + boundedLen);
    BuildHeader(out.data(), 4, status, 0, requestId, 0, 0, boundedLen, 0);
    if (boundedLen > 0 && body != nullptr) {
        std::memcpy(out.data() + kHeaderSize, body, boundedLen);
    }
    return WriteAll(fd, out.data(), out.size()) ? 1 : 0;
}
extern "C" int nexuslab_linux_hook_send_recv_packet(const char* cmd, uint32_t seq, const char* uin, const void* body, uint32_t bodyLen) {
    const int fd = g_recvFd.load();
    if (fd < 0) {
        return 0;
    }
    const uint32_t cmdLen = cmd != nullptr ? static_cast<uint32_t>(std::strlen(cmd)) : 0;
    const uint32_t uinLen = uin != nullptr ? static_cast<uint32_t>(std::strlen(uin)) : 0;
    const uint32_t boundedBody = bodyLen > kMaxBody ? kMaxBody : bodyLen;
    std::vector<uint8_t> out(kHeaderSize + cmdLen + uinLen + boundedBody);
    BuildHeader(out.data(), 6, 0, 0, 0, seq, cmdLen, boundedBody, uinLen);
    if (cmdLen > 0) {
        std::memcpy(out.data() + kHeaderSize, cmd, cmdLen);
    }
    if (uinLen > 0) {
        std::memcpy(out.data() + kHeaderSize + cmdLen, uin, uinLen);
    }
    if (boundedBody > 0 && body != nullptr) {
        std::memcpy(out.data() + kHeaderSize + cmdLen + uinLen, body, boundedBody);
    }
    return WriteAll(fd, out.data(), out.size()) ? 1 : 0;
}
extern "C" int nexuslab_linux_hook_login_uin(char* out, size_t cap) {
    if (out == nullptr || cap == 0) {
        return 0;
    }
    LoginSnapshot snap = DetectLoginState();
    if (!snap.loggedIn) {
        out[0] = '\0';
        return 0;
    }
    std::snprintf(out, cap, "%llu", snap.uin);
    return 1;
}
extern "C" int nexuslab_linux_hook_take_send(char* cmdBuf, size_t cmdCap, void* bodyBuf, size_t bodyCap, uint32_t* requestId, uint32_t* flags, size_t* bodyLenOut, int timeoutMs) {
    SendRequest req;
    if (!TakeSendRequest(&req, timeoutMs)) {
        return 0;
    }
    if (cmdBuf != nullptr && cmdCap > 0) {
        std::snprintf(cmdBuf, cmdCap, "%s", req.cmd.c_str());
    }
    size_t copyLen = req.body.size();
    if (copyLen > bodyCap) {
        copyLen = bodyCap;
    }
    if (bodyBuf != nullptr && copyLen > 0) {
        std::memcpy(bodyBuf, req.body.data(), copyLen);
    }
    if (requestId != nullptr) {
        *requestId = req.requestId;
    }
    if (flags != nullptr) {
        *flags = req.flags;
    }
    if (bodyLenOut != nullptr) {
        *bodyLenOut = copyLen;
    }
    return 1;
}
void SenderLoop() {
    while (!g_stopping.load()) {
        SendRequest req;
        if (!TakeSendRequest(&req, 200)) {
            continue;
        }
        std::fputs("[sender] got cmd=", stderr);
        std::fwrite(req.cmd.data(), 1, req.cmd.size(), stderr);
        std::fputc(10, stderr);
        if (nexuslab_napi_bridge_available()) {
            if (nexuslab_napi_bridge_post(req.requestId, req.cmd.c_str(), req.body.data(), static_cast<uint32_t>(req.body.size()))) {
                std::fputs("[sender] posted to js thread", stderr);
                std::fputc(10, stderr);
                continue;
            }
        }
        nexuslab_linux_hook_send_reply(req.requestId, -7, "bridge unavailable", 18);
    }
}

void ControlSession(int fd) {
    g_controlFd.store(fd);
    SendHello(fd, g_controlPath, static_cast<uint32_t>(::getpid()));
    unsigned long long lastPush = 0;
    while (!g_stopping.load()) {
        struct pollfd pfd = { fd, POLLIN, 0 };
        int r = ::poll(&pfd, 1, 200);
        if (r < 0 && errno == EINTR) continue;
        const unsigned long long now = MonotonicMs();
        if (now - lastPush >= 1500ull || lastPush == 0) {
            ReplyLoginState(fd, 0);
            lastPush = now;
        }
        if (r <= 0) continue;
        uint8_t head[kHeaderSize];
        if (!ReadAll(fd, head, kHeaderSize)) break;
        if (std::memcmp(head, "QHP1", 4) != 0) break;
        uint16_t op;
        uint32_t requestId;
        std::memcpy(&op, head + 6, 2);
        std::memcpy(&requestId, head + 8, 4);
        uint32_t cmdLen, bodyLen, msgLen;
        std::memcpy(&cmdLen, head + 20, 4);
        std::memcpy(&msgLen, head + 24, 4);
        std::memcpy(&bodyLen, head + 28, 4);
        if (cmdLen > kMaxCmd || bodyLen > kMaxBody) {
            break;
        }
        std::vector<uint8_t> rest(static_cast<size_t>(cmdLen) + bodyLen + msgLen);
        if (!rest.empty() && !ReadAll(fd, rest.data(), rest.size())) break;

        if (op == 1) {
            if (!SendHello(fd, g_controlPath, static_cast<uint32_t>(::getpid()))) break;
            continue;
        }
        if (op == 7) {
            ReplyLoginState(fd, requestId);
            continue;
        }
        if (op == 2) {
            const uint8_t* cmdPtr = rest.data();
            const uint8_t* msgPtr = cmdPtr + cmdLen;
            const uint8_t* bodyPtr = msgPtr + msgLen;
            SendRequest req;
            req.cmd.assign(reinterpret_cast<const char*>(cmdPtr), cmdLen);
            req.body.assign(reinterpret_cast<const char*>(bodyPtr), bodyLen);
            req.requestId = requestId;
            uint32_t flags = 0;
            std::memcpy(&flags, head + 16, 4);
            req.flags = flags;
            RememberReplyRoute(requestId, fd);
            std::fputs("[hook] send request", stderr);
            std::fputc(32, stderr);
            std::fwrite(req.cmd.data(), 1, req.cmd.size(), stderr);
            std::fputc(10, stderr);
            if (PostSendRequest(req)) {
                uint8_t ack[kHeaderSize];
                BuildHeader(ack, 3, 0, 0, requestId, 0, 0, 0, 0);
                if (!WriteAll(fd, ack, kHeaderSize)) break;
            } else {
                uint8_t err[kHeaderSize];
                BuildHeader(err, 5, -7, 0, requestId, 0, 0, 0, 0);
                if (!WriteAll(fd, err, kHeaderSize)) break;
            }
            continue;
        }
        uint8_t out[kHeaderSize + 64];
        BuildHeader(out, 5, -2, 0, requestId, 0, 0, 0, static_cast<uint32_t>(std::strlen("unsupported pipe op")));
        std::memcpy(out + kHeaderSize, "unsupported pipe op", std::strlen("unsupported pipe op"));
        if (!WriteAll(fd, out, kHeaderSize + std::strlen("unsupported pipe op"))) break;
    }
    ::close(fd);
}

void ControlLoop() {
    int listener = MakeListener(g_controlPath);
    if (listener < 0) return;
    while (!g_stopping.load()) {
        struct pollfd pfd = { listener, POLLIN, 0 };
        int r = ::poll(&pfd, 1, 500);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) continue;
        int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) continue;
        std::thread(ControlSession, fd).detach();
    }
    ::close(listener);
    ::unlink(g_controlPath);
}

void RecvSession(int fd) {
    g_recvFd.store(fd);
    SendHello(fd, g_recvPath, static_cast<uint32_t>(::getpid()));
    while (!g_stopping.load()) {
        struct pollfd pfd = { fd, POLLIN, 0 };
        int r = ::poll(&pfd, 1, 500);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) continue;
        uint8_t head[kHeaderSize];
        if (!ReadAll(fd, head, kHeaderSize)) break;
    }
    if (g_recvFd.load() == fd) g_recvFd.store(-1);
    ::close(fd);
}

void RecvLoop() {
    int listener = MakeListener(g_recvPath);
    if (listener < 0) return;
    while (!g_stopping.load()) {
        struct pollfd pfd = { listener, POLLIN, 0 };
        int r = ::poll(&pfd, 1, 500);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) continue;
        int fd = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) continue;
        std::thread(RecvSession, fd).detach();
    }
    ::close(listener);
    ::unlink(g_recvPath);
}

std::string RuntimeDir() {
    const char* env = ::getenv("NEXUSLAB_RUNTIME_DIR");
    if (env && *env) return env;
    const char* xdg = ::getenv("XDG_RUNTIME_DIR");
    std::string base;
    if (xdg && *xdg) {
        base = xdg;
    } else {
        base = "/tmp";
    }
    std::string dir = base + "/nexuslab";
    ::mkdir(dir.c_str(), 0700);
    return dir;
}

}

extern "C" {

const char* nexuslab_linux_hook_backend_version() {
    return kBackendVersion;
}

int nexuslab_linux_hook_is_loaded() {
    return g_loaded.load() ? 1 : 0;
}

int nexuslab_linux_hook_start_dynamic(const char* runtimeDir) {
    if (g_loaded.load()) return 0;
    std::string dir = (runtimeDir && *runtimeDir) ? std::string(runtimeDir) : RuntimeDir();
    std::string cp = dir + "/mojo." + std::to_string(::getpid()) + ".control.sock";
    std::string rp = dir + "/mojo." + std::to_string(::getpid()) + ".recv.sock";
    ::mkdir(dir.c_str(), 0700);
    std::snprintf(g_controlPath, sizeof(g_controlPath), "%s", cp.c_str());
    std::snprintf(g_recvPath, sizeof(g_recvPath), "%s", rp.c_str());
    g_stopping.store(false);
    g_controlThread = std::thread(ControlLoop);
    g_recvThread = std::thread(RecvLoop);
    std::thread senderThread(SenderLoop);
    senderThread.detach();
    g_controlThread.detach();
    g_recvThread.detach();
    g_loaded.store(true);
    return 1;
}

int nexuslab_linux_hook_stop_dynamic() {
    if (!g_loaded.load()) return 0;
    g_stopping.store(true);
    if (g_controlThread.joinable()) g_controlThread.join();
    if (g_recvThread.joinable()) g_recvThread.join();
    ::unlink(g_controlPath);
    ::unlink(g_recvPath);
    g_loaded.store(false);
    return 1;
}

const char* nexuslab_linux_hook_control_socket() {
    return g_controlPath;
}

const char* nexuslab_linux_hook_recv_socket() {
    return g_recvPath;
}

}

bool IsElectronChildProcess() {
    int fd = ::open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[4096];
    const ssize_t length = ::read(fd, buffer, sizeof(buffer) - 1);
    ::close(fd);
    if (length <= 0) {
        return false;
    }
    buffer[length] = 0;
    for (ssize_t i = 0; i < length; ++i) {
        if (buffer[i] == 0) {
            buffer[i] = ' ';
        }
    }
    return std::strstr(buffer, "--type=") != nullptr;
}

__attribute__((constructor, used, visibility("default"))) void nexuslab_auto_start() {
    if (g_loaded.load()) {
        return;
    }
    if (IsElectronChildProcess()) {
        return;
    }
    const char* dir = ::getenv("NEXUSLAB_RUNTIME_DIR");
    ::snprintf(g_bootRuntimeDir, sizeof(g_bootRuntimeDir), "%s",
               (dir && *dir) ? dir : "");
    nexuslab_napi::InstallNapiHooks();
}
