#include "signals.h"


#include <cstdint>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <fcntl.h>
#include <time.h>
#include <cstdio>
#include <cstdlib>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cerrno>
#include <cstring>
#include <initializer_list>
#include <linux/futex.h>

#include "arm64_compat.h"
#include "kevent.h"
#include "darwin.h"
#include "loader.h"
#include "log.h"
#include "memobj.h"
#include "proc.h"
#include "trap.h"
#include "vm.h"

extern "C" void idroid_signal_entry(int, siginfo_t*, void*);

namespace idroid {

namespace {
// Host-TLS mirror of this thread's ThreadHost so idroid_enter_guest_regs can load
// ThreadHost* into TPIDR_EL0 even when called from a regular host pthread stack.
thread_local ThreadHost* g_tls_th = nullptr;
uint64_t g_pacga_key[2]{};
}  // namespace

void init_pauth_fallback_key() {
  size_t done = 0;
  auto* bytes = reinterpret_cast<uint8_t*>(g_pacga_key);
  while (done < sizeof g_pacga_key) {
    ssize_t n = getrandom(bytes + done, sizeof g_pacga_key - done, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    done += static_cast<size_t>(n);
  }
  if (done != sizeof g_pacga_key) {
    timespec now{};
    clock_gettime(CLOCK_MONOTONIC, &now);
    g_pacga_key[0] = (static_cast<uint64_t>(now.tv_sec) << 32) ^ now.tv_nsec ^ getpid();
    g_pacga_key[1] = (reinterpret_cast<uint64_t>(&g_pacga_key) << 17) ^
                     (static_cast<uint64_t>(now.tv_nsec) << 32) ^ gettid();
  }
}

int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*main)(void*), void* arg) {
  sigset_t set, old;
  sigemptyset(&set);
  sigaddset(&set, kDumpSignal);
  sigaddset(&set, kSuspendSignal);
  pthread_sigmask(SIG_BLOCK, &set, &old);
  int r = pthread_create(t, attr, main, arg);
  pthread_sigmask(SIG_SETMASK, &old, nullptr);
  return r;
}

// kDumpSignal reaches guest threads only: the signal entry finds a thread's block from its
// alternate stack, which the kernel's own threads (timers, the panel's link) do not have.
// The process starts with it blocked, and a thread takes it while it can run guest code.
static void dump_signal_mask(int how) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, kDumpSignal);
  sigaddset(&set, kSuspendSignal);
  pthread_sigmask(how, &set, nullptr);
}
extern char g_exe_path[1024];

namespace {

// The blocks (a thread's ThreadHost and the stack its traps run on) of threads that have
// ended. A thread cannot unmap the stack it is ending on, so its block waits here until
// the thread is gone and the next new thread takes it over.
struct Retired {
  uint64_t base;
  int32_t tid;
};
constexpr int kMaxRetired = 256;
Retired g_retired[kMaxRetired];
int g_nretired = 0;
std::atomic<int> g_retired_lock{0};

struct RetiredHold {
  RetiredHold() { while (g_retired_lock.exchange(1, std::memory_order_acquire)) sched_yield(); }
  ~RetiredHold() { g_retired_lock.store(0, std::memory_order_release); }
};

bool thread_gone(int32_t tid) { return syscall(SYS_tgkill, getpid(), tid, 0) != 0 && errno == ESRCH; }

// A retired block whose thread is gone (0: none).
uint64_t take_retired() {
  RetiredHold h;
  for (int i = 0; i < g_nretired; ++i)
    if (thread_gone(g_retired[i].tid)) {
      uint64_t base = g_retired[i].base;
      g_retired[i] = g_retired[--g_nretired];
      return base;
    }
  return 0;
}

// The threads that can run guest code, for thread_suspend_port to find by their ports.
constexpr int kMaxLive = 1024;
std::atomic<ThreadHost*> g_live[kMaxLive];

void live_add(ThreadHost* th) {
  for (auto& slot : g_live) {
    ThreadHost* none = nullptr;
    if (slot.compare_exchange_strong(none, th)) return;
  }
  logf("ikernel: more than %d threads: thread_suspend will not find thread %d", kMaxLive, th->host_tid);
}

void live_remove(ThreadHost* th) {
  for (auto& slot : g_live) {
    ThreadHost* was = th;
    if (slot.compare_exchange_strong(was, nullptr)) return;
  }
}

ThreadHost* live_find(uint32_t port) {
  if (!port) return nullptr;
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (th && __atomic_load_n(&th->thread_port, __ATOMIC_ACQUIRE) == port) return th;
  }
  return nullptr;
}

long futex(int32_t* word, int op, int32_t val, const struct timespec* ts = nullptr) {
  return syscall(SYS_futex, word, op, val, ts, nullptr, 0);
}

int32_t load(const int32_t* w) { return __atomic_load_n(w, __ATOMIC_SEQ_CST); }

// Stands still with the guest registers `uc` while the thread is suspended.
void park(ThreadHost* th, ucontext_t* uc) {
  int saved = errno;
  for (;;) {
    th->stopped_uc = uc;
    __atomic_store_n(&th->stopped, 1, __ATOMIC_SEQ_CST);
    futex(&th->stopped, FUTEX_WAKE_PRIVATE, INT32_MAX);
    for (int32_t c; (c = load(&th->suspend_count)) > 0;) futex(&th->suspend_count, FUTEX_WAIT_PRIVATE, c);
    __atomic_store_n(&th->stopped, 0, __ATOMIC_SEQ_CST);
    // A suspend between the count reaching 0 and `stopped` clearing saw the thread stopped:
    // it stays so.
    if (load(&th->suspend_count) == 0) break;
  }
  errno = saved;
}

// The system call a thread is in: entered, and left (where it stops if suspended meanwhile).
// call_state is 1 in a call, 2 once a suspender has taken the call's registers as the
// thread's (the thread is then stopped without a signal, which would interrupt the call).
inline void call_enter(ThreadHost* th, ucontext_t* uc) {
  th->in_call = uc;
  __atomic_store_n(&th->call_state, 1, __ATOMIC_SEQ_CST);
}

inline void call_leave(ThreadHost* th, ucontext_t* uc) {
  int32_t was = __atomic_exchange_n(&th->call_state, 0, __ATOMIC_SEQ_CST);
  if (was == 2 || load(&th->suspend_count) > 0) park(th, uc);
  th->in_call = nullptr;
}

}  // namespace

void stop_if_suspended(ThreadHost* th, ucontext_t* uc) {
  if (load(&th->suspend_count) > 0) park(th, uc);
}

int thread_suspend_port(uint32_t port) {
  ThreadHost* th = live_find(port);
  if (!th) {
    logf("ikernel: thread_suspend: no thread of port %#x", port);
    return 4;  // KERN_INVALID_ARGUMENT
  }
  if (th == g_tls_th) return 4;  // suspending oneself: nothing would resume it here
  if (__atomic_fetch_add(&th->suspend_count, 1, __ATOMIC_SEQ_CST) > 0) return 0;
  for (int tries = 0; tries < 500; ++tries) {
    if (load(&th->stopped)) return 0;
    int32_t in = 1;
    if (__atomic_compare_exchange_n(&th->call_state, &in, 2, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ||
        in == 2)
      return 0;
    if (syscall(SYS_tgkill, getpid(), th->host_tid, kSuspendSignal) != 0 && errno == ESRCH) return 0;
    struct timespec ts = {0, 2 * 1000 * 1000};
    futex(&th->stopped, FUTEX_WAIT_PRIVATE, 0, &ts);
  }
  logf("ikernel: thread_suspend: thread %d did not stop in a second", th->host_tid);
  __atomic_fetch_sub(&th->suspend_count, 1, __ATOMIC_SEQ_CST);
  futex(&th->suspend_count, FUTEX_WAKE_PRIVATE, INT32_MAX);
  return 5;  // KERN_FAILURE
}

int thread_resume_port(uint32_t port) {
  ThreadHost* th = live_find(port);
  if (!th) return 4;
  for (int32_t c = load(&th->suspend_count);;) {
    if (c <= 0) return 5;  // KERN_FAILURE: not suspended
    if (__atomic_compare_exchange_n(&th->suspend_count, &c, c - 1, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
      if (c == 1) futex(&th->suspend_count, FUTEX_WAKE_PRIVATE, INT32_MAX);
      return 0;
    }
  }
}

int thread_get_state_port(uint32_t port, uint32_t flavor, uint32_t* out, uint32_t* count) {
  ThreadHost* th = live_find(port);
  if (!th) return 4;
  constexpr uint32_t kWords = 68;  // ARM_THREAD_STATE64_COUNT
  uint32_t head = flavor == 1 ? 2 : 0;
  if ((flavor != 6 && flavor != 1) || *count < head + kWords) {
    logf("ikernel: thread_get_state: flavor %u count %u", flavor, *count);
    return 4;
  }
  ucontext_t* uc = nullptr;
  if (th == g_tls_th) {
    uc = th->in_call;
  } else {
    if (load(&th->suspend_count) <= 0) {
      logf("ikernel: thread_get_state of thread %d, which is not suspended", th->host_tid);
      return 5;
    }
    uc = load(&th->stopped) ? th->stopped_uc : __atomic_load_n(&th->in_call, __ATOMIC_ACQUIRE);
  }
  if (!uc) return 5;
  auto& m = uc->uc_mcontext;
  // arm_thread_state64: x0..x28, fp, lr, sp, pc, cpsr, flags (NO_PTRAUTH: plain pointers)
  uint64_t st[34];
  for (int i = 0; i < 29; ++i) st[i] = m.regs[i];
  st[29] = m.regs[29];
  st[30] = m.regs[30];
  st[31] = m.sp;
  st[32] = m.pc;
  uint32_t tail[2] = {static_cast<uint32_t>(m.pstate), 1};
  memcpy(&st[33], tail, 8);
  if (head) {
    out[0] = 6;  // ARM_THREAD_STATE64
    out[1] = kWords;
  }
  memcpy(out + head, st, sizeof st);
  *count = head + kWords;
  return 0;
}

void thread_retire() {
  ThreadHost* th = current_thread();
  if (!th) return;
  dump_signal_mask(SIG_BLOCK);
  live_remove(th);
  RetiredHold h;
  if (g_nretired == kMaxRetired) {
    // Full: give back the ones whose threads are gone.
    for (int i = 0; i < g_nretired;) {
      if (thread_gone(g_retired[i].tid)) {
        munmap(reinterpret_cast<void*>(g_retired[i].base), ThreadHost::kStackSize);
        g_retired[i] = g_retired[--g_nretired];
      } else {
        ++i;
      }
    }
  }
  if (g_nretired < kMaxRetired) g_retired[g_nretired++] = {reinterpret_cast<uint64_t>(th), static_cast<int32_t>(gettid())};
}

void threads_retired_reset() {
  // After fork: the list's lock may have been held by a thread that is not here. The
  // blocks listed are threads' of the parent, gone here: the next new threads take them.
  g_retired_lock.store(0);
  // The threads of the parent but this one are not here.
  for (auto& slot : g_live)
    if (slot.load() != g_tls_th) slot.store(nullptr);
}

ThreadHost* thread_prepare() {
  // 256 KiB, aligned to its size so the handler finds the block from sp.
  constexpr uint64_t kSize = ThreadHost::kStackSize;
  uint64_t base = take_retired();
  if (!base) {
    auto* raw = static_cast<uint8_t*>(mmap(nullptr, 2 * kSize, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (raw == MAP_FAILED) fatal("alt stack");
    base = (reinterpret_cast<uint64_t>(raw) + kSize - 1) & ~(kSize - 1);
    if (base > reinterpret_cast<uint64_t>(raw)) munmap(raw, base - reinterpret_cast<uint64_t>(raw));
    uint64_t end = reinterpret_cast<uint64_t>(raw) + 2 * kSize;
    if (end > base + kSize) munmap(reinterpret_cast<void*>(base + kSize), end - base - kSize);
  }
  auto* th = reinterpret_cast<ThreadHost*>(base);
  memset(th, 0, offsetof(ThreadHost, fast_q));
  th->fast_uc.uc_mcontext.fault_address = 0;
  th->magic = ThreadHost::kMagic;
  uint64_t x18;
  asm volatile("mov %0, x18" : "=r"(x18));
  th->host_x18 = x18;
  uint64_t tpidr;
  asm volatile("mrs %0, tpidr_el0" : "=r"(tpidr));
  th->host_tpidr = tpidr;
  th->host_tid = static_cast<int32_t>(gettid());
  th->suspend_count = 0;
  th->stopped = 0;
  th->stopped_uc = nullptr;
  th->call_state = 0;
  th->cur_num = 0;
  th->cur_kind = 0;
  g_tls_th = th;
  live_add(th);
  stack_t ss{};
  ss.ss_sp = reinterpret_cast<void*>(base + ThreadHost::kAltStackOffset);
  ss.ss_size = kSize - ThreadHost::kAltStackOffset;
  if (sigaltstack(&ss, nullptr) != 0) fatal("sigaltstack");
  dump_signal_mask(SIG_UNBLOCK);
  // Apple's code signs pointers; with the address keys off every PAC* leaves the
  // pointer as it is and every AUT* passes, as the preprocessed cache expects.
  if (prctl(60 /* PR_PAC_SET_ENABLED_KEYS */, 0, 0, 0, 0) != 0)
    ILOG(kLoad, "PR_PAC_SET_ENABLED_KEYS failed; native PAuth semantics may remain enabled");
  return th;
}

ThreadHost* current_thread() {
  uint64_t sp = reinterpret_cast<uint64_t>(__builtin_frame_address(0));
  auto* th = reinterpret_cast<ThreadHost*>(sp & ~(ThreadHost::kStackSize - 1));
  return th->magic == ThreadHost::kMagic ? th : nullptr;
}

bool image_at(uint64_t pc, char* name, size_t cap, uint64_t* off) {
  if (!loader::g_cache.base || !loader::g_cache.size) return false;
  uint32_t images[2];
  memcpy(images, reinterpret_cast<const void*>(loader::g_cache.base + 0x1c0), sizeof images);
  if (images[1] == 0 || images[1] > 20000) return false;
  struct Info { uint64_t address, mod_time, inode; uint32_t path_offset, pad; };
  for (uint32_t idx = 0; idx < images[1]; ++idx) {
    Info info{};
    memcpy(&info, reinterpret_cast<const void*>(loader::g_cache.base + images[0] + idx * sizeof info), sizeof info);
    const char* path = reinterpret_cast<const char*>(loader::g_cache.base + info.path_offset);
    // The table is in address order: an image covers from its address to the next one's.
    uint64_t end = loader::g_cache.base + loader::g_cache.size;
    if (idx + 1 < images[1]) {
      Info next{};
      memcpy(&next, reinterpret_cast<const void*>(loader::g_cache.base + images[0] + (idx + 1) * sizeof info), sizeof next);
      end = next.address;
    }
    if (pc >= info.address && pc < end) {
      snprintf(name, cap, "%s", path);
      *off = pc - info.address;
      return true;
    }
  }
  return false;
}

namespace {
// Two words of guest memory that may not be mapped, read without faulting the kernel: a
// frame-pointer walk of a thread of a stalled program (the stall watchdog dumps threads that
// are running anything at all) must not end the process it is describing.
bool read_guest_words(uint64_t addr, uint64_t* out, size_t n) {
  iovec local = {out, n * 8}, remote = {reinterpret_cast<void*>(addr), n * 8};
  return process_vm_readv(static_cast<pid_t>(syscall(SYS_getpid)), &local, 1, &remote, 1, 0) ==
         static_cast<ssize_t>(n * 8);
}
}  // namespace

void log_guest_frames(uint64_t fp) {
  // Frame-pointer walk through guest frames, each named by the image that holds it. A bare
  // address is what made a whole boot's reports unreadable: 31 frames of 0x18ab... say
  // nothing about which daemon's code, or which library's, was on the stack when a daemon
  // trapped -- and that is the one thing a reader wants (a crash in libc++abi's abort() is a
  // daemon that gave up; a crash in another library is a fault of ours).
  for (int i = 0; i < 32 && vm::in_guest(fp) && (fp & 7) == 0; ++i) {
    uint64_t f[2];
    if (!read_guest_words(fp, f, 2)) break;
    uint64_t next = f[0], ret = f[1];
    uint64_t pc = ret & 0x0000007FFFFFFFFFull;
    char image[192] = "";
    uint64_t off = 0;
    if (image_at(pc, image, sizeof image, &off))
      logf("  frame %2d %#llx %s+%#llx", i, (unsigned long long)pc, image, (unsigned long long)off);
    else
      logf("  frame %2d %#llx", i, (unsigned long long)pc);
    if (next <= fp) break;
    fp = next;
  }
}

// --dump-kevents: crash reports carry the kqueue flight recorder and every kqueue's knotes.
// Off by default: a crash a boot survives (libc++abi's abort() in one guest) needs its own
// reason, and 160 lines of another subsystem's events beside it is what buried it.
bool g_dump_wanted = false;

void signals_set_dump_kevents() { g_dump_wanted = true; }

namespace {

// Reads guest memory that may not be mapped: false where any of it is not.
bool read_guest(uint64_t addr, void* out, size_t n) {
  iovec local = {out, n}, remote = {reinterpret_cast<void*>(addr), n};
  return process_vm_readv(static_cast<pid_t>(syscall(SYS_getpid)), &local, 1, &remote, 1, 0) ==
         static_cast<ssize_t>(n);
}

// A C string of the guest's, for the log: up to cap - 1 bytes, as far as it can be read.
void read_guest_string(uint64_t addr, char* out, size_t cap) {
  size_t n = 0;
  while (n + 1 < cap) {
    // To the end of the page, so that a string that ends before unmapped memory is read.
    size_t want = std::min<size_t>(cap - 1 - n, vm::kPage - (addr + n) % vm::kPage);
    if (!read_guest(addr + n, out + n, want)) break;
    if (void* nul = memchr(out + n, 0, want)) {
      n = static_cast<char*>(nul) - out;
      break;
    }
    n += want;
  }
  out[n] = 0;
  for (char* c = out; *c; ++c)
    if (*c == '\n') *c = ' ';
}

}  // namespace

// What the process's libraries left for the crash reporter: each image of the shared cache
// may have a __crash_info section (crashreporter_annotations_t: a version, then pointers to
// a message, a signature, a backtrace and a second message), where abort(), assertions,
// the Swift runtime, libdispatch and others put the reason before they stop the process.
// On a phone the reason is in the crash log; here it is logged with the fault.
void log_crash_messages() {
  const uint64_t base = loader::g_cache.base;
  uint32_t images[2];  // imagesOffset, imagesCount
  if (!base || !read_guest(base + 0x1c0, images, sizeof images) || images[1] > 20000) return;
  for (uint32_t i = 0; i < images[1]; ++i) {
    struct { uint64_t address, mod_time, inode; uint32_t path_offset, pad; } info;
    if (!read_guest(base + images[0] + i * sizeof info, &info, sizeof info)) return;
    uint32_t mh[8];  // mach_header_64: magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds
    if (!read_guest(info.address, mh, sizeof mh) || mh[0] != 0xfeedfacf || mh[5] > (1u << 20)) continue;
    static uint8_t cmds[1u << 16];
    const uint32_t size = std::min<uint32_t>(mh[5], sizeof cmds);
    if (!read_guest(info.address + sizeof mh, cmds, size)) continue;
    for (uint32_t at = 0, k = 0; k < mh[4] && at + 8 <= size; ++k) {
      uint32_t cmd, len;
      memcpy(&cmd, cmds + at, 4);
      memcpy(&len, cmds + at + 4, 4);
      if (len < 8 || len > size - at) break;
      if (cmd == 0x19 && len >= 72) {  // LC_SEGMENT_64, its sections after 72 bytes, 80 each
        uint32_t nsects;
        memcpy(&nsects, cmds + at + 64, 4);
        for (uint32_t n = 0; n < nsects && 72 + (n + 1) * 80ull <= len; ++n) {
          const uint8_t* sect = cmds + at + 72 + n * 80;
          if (strncmp(reinterpret_cast<const char*>(sect), "__crash_info", 16) != 0) continue;
          uint64_t addr, fields[5];
          memcpy(&addr, sect + 32, 8);
          if (!read_guest(addr, fields, sizeof fields)) continue;
          static const char* const kNames[] = {nullptr, "message", "signature", "backtrace", "message 2"};
          for (int f = 1; f < 5; ++f) {
            if (!fields[f]) continue;
            char text[1024], path[256];
            read_guest_string(fields[f], text, sizeof text);
            read_guest_string(base + info.path_offset, path, sizeof path);
            const char* name = strrchr(path, '/');
            if (text[0]) logf("  %s's %s: %s", name ? name + 1 : path, kNames[f], text);
          }
        }
      }
      at += len;
    }
  }
}

namespace {

// --probe: debugging breakpoints in guest code. A probe logs the registers when its
// address is reached, up to its hit limit. The instruction is put back to run; a second
// breakpoint on the next instruction re-arms the probe (not after a branch: one hit).
struct Probe {
  uint64_t addr;
  uint32_t orig, next_orig;
  int hits_left;
  bool armed, rearm_armed;
  int reg;         // -1, or: also log the 8 bytes at x[reg] + off
  int64_t off;
  int64_t off2;    // INT64_MIN, or: and the 8 bytes at that value + off2
};
Probe g_probes[64];
int g_nprobes = 0;
constexpr uint32_t kProbeBrk = 0xD420FA00, kRearmBrk = 0xD420FA20;  // brk #0x7d0 / #0x7d1

bool poke(uint64_t addr, uint32_t insn) { return vm::write_code(addr, &insn, 4); }

bool is_branch(uint32_t i) {
  return (i & 0x7C000000) == 0x14000000 ||  // b, bl
         (i & 0xFF000010) == 0x54000000 ||  // b.cond
         (i & 0x7E000000) == 0x34000000 ||  // cbz, cbnz
         (i & 0x7E000000) == 0x36000000 ||  // tbz, tbnz
         (i & 0xFE000000) == 0xD6000000;    // br, blr, ret (and the authenticated forms)
}

bool probe_hit(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  for (int k = 0; k < g_nprobes; ++k) {
    Probe& p = g_probes[k];
    if (m.pc == p.addr && p.armed) {
      logf("probe %#llx tid %d: x0 %#llx x1 %#llx x2 %#llx x3 %#llx x8 %#llx x9 %#llx x19 %#llx x20 %#llx lr %#llx",
           (unsigned long long)p.addr, static_cast<int>(gettid()), (unsigned long long)m.regs[0],
           (unsigned long long)m.regs[1], (unsigned long long)m.regs[2], (unsigned long long)m.regs[3],
           (unsigned long long)m.regs[8], (unsigned long long)m.regs[9], (unsigned long long)m.regs[19],
           (unsigned long long)m.regs[20], (unsigned long long)m.regs[30]);
      if (p.reg >= 0) {
        uint64_t a = m.regs[p.reg] + p.off, v = 0, v2 = 0;
        if (vm::range_in_guest(a, 8)) memcpy(&v, reinterpret_cast<void*>(a), 8);
        if (p.off2 != INT64_MIN && vm::range_in_guest(v + p.off2, 8))
          memcpy(&v2, reinterpret_cast<void*>(v + p.off2), 8);
        logf("  [x%d+%#llx] = %#llx%s%#llx", p.reg, (unsigned long long)p.off, (unsigned long long)v,
             p.off2 != INT64_MIN ? " -> " : " ", (unsigned long long)v2);
      }
      poke(p.addr, p.orig);
      p.armed = false;
      if (--p.hits_left > 0 && !is_branch(p.orig)) {
        memcpy(&p.next_orig, reinterpret_cast<void*>(p.addr + 4), 4);
        p.rearm_armed = poke(p.addr + 4, kRearmBrk);
      }
      return true;
    }
    if (m.pc == p.addr + 4 && p.rearm_armed) {
      poke(p.addr + 4, p.next_orig);
      p.rearm_armed = false;
      p.armed = poke(p.addr, kProbeBrk);
      return true;
    }
  }
  return false;
}

// Where in the shared cache a guest address is: the image's name (from the cache's own
// image table) and the offset into it, as an address llvm-addr2line wants. A crash inside
// newfs_apfs is otherwise a bare PC: an instruction word, an image name and an offset turn
// it into "this one instruction, in this library, at this offset".
void crash_report(int sig, siginfo_t* si, ucontext_t* uc, const char* why) {
  auto& m = uc->uc_mcontext;
  logf("ikernel: guest %s (%s pid %d): signal %d code %d pc %#llx lr %#llx sp %#llx fault %#llx", why,
       g_exe_path, proc::self_pid(), sig, si->si_code, (unsigned long long)m.pc, (unsigned long long)m.regs[30],
       (unsigned long long)m.sp, (unsigned long long)reinterpret_cast<uint64_t>(si->si_addr));
  for (int i = 0; i < 30; i += 4)
    logf("  x%-2d %016llx x%-2d %016llx x%-2d %016llx x%-2d %016llx", i,
         (unsigned long long)m.regs[i], i + 1, (unsigned long long)m.regs[i + 1], i + 2,
         (unsigned long long)(i + 2 < 31 ? m.regs[i + 2] : 0), i + 3,
         (unsigned long long)(i + 3 < 31 ? m.regs[i + 3] : 0));
  log_guest_frames(m.regs[29]);
  // The instruction itself: without it a SIGILL in code ikernel has no source for is a
  // report nobody can act on (decode it: aarch64-linux-gnu-objdump -D -b binary).
  uint32_t insn = 0;
  if (vm::in_guest(m.pc)) memcpy(&insn, reinterpret_cast<void*>(m.pc), sizeof insn);
  char image[256] = "";
  uint64_t off = 0;
  if (image_at(m.pc, image, sizeof image, &off))
    logf("  insn %08x at %s+%#llx", insn, image, (unsigned long long)off);
  else
    logf("  insn %08x at pc %#llx (not in the shared cache)", insn, (unsigned long long)m.pc);
  log_crash_messages();
}

// Linux's AArch64 signal frame carries the guest's SIMD/FP registers in an extensible
// context record. JSCVT reads a D register and writes a W register, so emulate it there
// when a host CPU does not implement FEAT_JSCVT.
struct Aarch64ContextHeader {
  uint32_t magic;
  uint32_t size;
};

struct Aarch64FpsimdContext {
  Aarch64ContextHeader head;
  uint32_t fpsr;
  uint32_t fpcr;
  uint8_t vregs[32][16];
};

constexpr uint32_t kFpsimdMagic = 0x46508001;
constexpr uint32_t kFpsrIOC = 1u << 0;
constexpr uint32_t kFpsrIXC = 1u << 4;
constexpr uint32_t kFpsrIDC = 1u << 7;
constexpr uint32_t kFpcrFZ = 1u << 24;
constexpr uint64_t kPstateNZCV = 0xF0000000ull;

Aarch64FpsimdContext* find_fpsimd_context(ucontext_t* uc) {
  auto* records = reinterpret_cast<uint8_t*>(uc->uc_mcontext.__reserved);
  constexpr size_t bytes = sizeof(uc->uc_mcontext.__reserved);
  for (size_t offset = 0; offset + sizeof(Aarch64ContextHeader) <= bytes;) {
    Aarch64ContextHeader head{};
    memcpy(&head, records + offset, sizeof head);
    if (head.magic == 0 && head.size == 0) return nullptr;
    if (head.size < sizeof(Aarch64ContextHeader) || head.size > bytes - offset) return nullptr;
    if (head.magic == kFpsimdMagic && head.size >= sizeof(Aarch64FpsimdContext))
      return reinterpret_cast<Aarch64FpsimdContext*>(records + offset);
    offset += head.size;
  }
  return nullptr;
}

// Is this a HINT? AArch64 puts the HINTs in one encoding group: bits 31..12 = 0xD5032, with
// the operation in bits 11..5 and 11111 in bits 4..0. NOP, YIELD, WFE, WFI, SEV, SEVL, the
// PAC/AUT hints, BTI, and the unallocated slots a newer architecture may fill. By definition
// a HINT does nothing where the core does not know it, so it is never a fault: XNU's handler
// skips one, and this handler must too, or the host's ignorance of a HINT ends a boot.
// (The rest of the 0xD5 space is a system instruction -- MSR/MRS/SYS/DC -- which is not a
// HINT and has to keep going to emulate_sysreg.)
static bool is_hint(uint32_t insn) {
  return (insn & 0xFFFFF01Fu) == 0xD503201Fu;
}

// The kind of instruction ikernel itself stopped on, said in words: the log goes to a phone,
// and a reader there has neither the build nor a disassembler. A system register access is
// the one that must be found by reading this line -- it is the class that ended a boot 0.5 s
// in, and nothing in the log said which one it was (mrs tpidrro_el0, in an entry path that
// runs at EL1 with SPSel=0).
static const char* own_insn_kind(uint32_t insn) {
  if (is_hint(insn)) return "a HINT: skip it, it does nothing";
  // MSR (register) / MRS: 1101 0101 00L 1 o0 op1 CRn CRm op2 Rt
  // MRS/MSR take op0=2 or 3 in bits 20..19; SYS/SYSL/DC/IC/AT take 1 -- all with
  // bits 31..22 = 1101010100 and bit 21 (L) either way. Only the first class names a
  // register by its CRn/CRm/op2, which is what a reader has to look up.
  if ((insn & 0xFFD00000u) == 0xD5100000u)
    return "a system register access (MRS/MSR): this path cannot touch EL1 registers";
  // SYS / SYSL (cache maintenance, TLB, barriers by name): 1101 0101 00L 0 ...
  if ((insn & 0xFFC00000u) == 0xD5000000u) return "a SYS/SYSL: cache or TLB maintenance";
  if ((insn & 0xFF000000u) == 0xD5000000u)
    return "a barrier or cache/AT op in the 0xD5 space (isb, dsb, dc, ic)";
  return "not a HINT and not a system instruction the kernel knows";
}

bool skip_hint(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t instruction;
  memcpy(&instruction, reinterpret_cast<void*>(m.pc), sizeof instruction);
  if (!is_hint(instruction)) return false;
  m.pc += 4;  // a HINT the host does not know is still a HINT: it did its nothing
  return true;
}

bool emulate_pauth(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t instruction;
  memcpy(&instruction, reinterpret_cast<void*>(m.pc), sizeof instruction);
  arm64_compat::PAuthInstruction pauth{};
  if (!arm64_compat::decode_pauth(instruction, &pauth)) return false;

  switch (pauth.kind) {
    case arm64_compat::PAuthKind::kNoop:
      // thread_prepare disables IA/IB/DA/DB keys; XPAC on an unsigned pointer is also a no-op.
      m.pc += 4;
      return true;
    case arm64_compat::PAuthKind::kBranch:
    case arm64_compat::PAuthKind::kBranchLink: {
      const uint64_t target = pauth.rn == 31 ? 0 : m.regs[pauth.rn];
      if (pauth.kind == arm64_compat::PAuthKind::kBranchLink) m.regs[30] = m.pc + 4;
      m.pc = target;
      return true;
    }
    case arm64_compat::PAuthKind::kPacga: {
      const uint64_t data = pauth.rn == 31 ? 0 : m.regs[pauth.rn];
      const uint64_t modifier = pauth.rm == 31 ? 0 : m.regs[pauth.rm];
      if (pauth.rd != 31)
        m.regs[pauth.rd] = arm64_compat::pacga_fallback(data, modifier, g_pacga_key[0], g_pacga_key[1]);
      m.pc += 4;
      return true;
    }
    case arm64_compat::PAuthKind::kHint:
      // A HINT (PACIA1716 and the like): nothing to do with the keys off.
      m.pc += 4;
      return true;
    case arm64_compat::PAuthKind::kLdra: {
      // LDRA: a load the host's CPU does not know (this phone has no FEAT_PAuth), so it is
      // performed here. With the address keys off, the authentication it would apply is the
      // identity, and the value the guest gets is exactly the one in its memory -- masking or
      // normalising the pointer would hand back something the hardware never would.
      //
      // This is what killed powerd, containermanagerd, UserEventAgent and bluetoothd at
      // 10:56: libc++abi reads a thread's saved state back through ldraa, so a daemon that
      // reached abort() took SIGILL a few instructions in and the log lost the reason it had
      // aborted. (What launchd then asserted over is its own question and this does not
      // answer it.)
      const uint64_t base = pauth.rn == 31 ? m.sp : m.regs[pauth.rn];
      const uint64_t address = base + static_cast<uint64_t>(pauth.offset);
      uint64_t loaded = 0;
      if (!read_guest(address, &loaded, sizeof loaded)) {
        // The load faulted. The guest must be told what actually happened: the address it
        // read is not readable, which is a SIGSEGV at `address`, not a SIGILL at this
        // instruction -- returning false here would report the instruction and bury the
        // address, and a reader chasing an "illegal instruction" that the kernel itself
        // decodes would be sent looking for the wrong bug.
        //
        // (This is the case powerd and containermanagerd hit at 3.3 s: the value in x9 is a
        // pointer to a heap block their task has not mapped. The kernel can say the address;
        // it cannot say why the program kept a pointer to memory it does not own.)
        logf("ikernel: %s ldraa: the address %#llx is not readable in this task", g_exe_path,
             (unsigned long long)address);
        proc::path_of(proc::self_pid(), g_exe_path, sizeof g_exe_path);   // name the program
        siginfo_t fault{};
        fault.si_signo = SIGSEGV;
        fault.si_code = SEGV_MAPERR;
        fault.si_addr = reinterpret_cast<void*>(address);
        crash_report(SIGSEGV, &fault, uc, "ldraa fault");
        trap::guest_crashed(SIGSEGV);
        return true;                           // never returns: guest_crashed exits
      }
      if (pauth.rd != 31) m.regs[pauth.rd] = loaded;
      // Rn = 31 is SP in this encoding, and writing x31 would write nothing.
      if (pauth.writeback) {
        if (pauth.rn == 31) m.sp = address;
        else m.regs[pauth.rn] = address;
      }
      m.pc += 4;
      return true;
    }
    case arm64_compat::PAuthKind::kNone:
      return false;
  }
  return false;
}

bool emulate_jscvt(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t instruction;
  memcpy(&instruction, reinterpret_cast<void*>(m.pc), sizeof instruction);
  unsigned rd, rn;
  if (!arm64_compat::decode_fjcvtzs(instruction, &rd, &rn)) return false;

  Aarch64FpsimdContext* fp = find_fpsimd_context(uc);
  if (!fp) return false;
  uint64_t sourceBits;
  memcpy(&sourceBits, fp->vregs[rn], sizeof sourceBits);
  double source;
  memcpy(&source, &sourceBits, sizeof source);

  // Honor FPCR.FZ for a subnormal operand, as the hardware operation does.
  const uint64_t exponent = (sourceBits >> 52) & 0x7FF;
  const uint64_t fraction = sourceBits & ((1ull << 52) - 1);
  bool flushed = (fp->fpcr & kFpcrFZ) && exponent == 0 && fraction != 0;
  if (flushed) source = (sourceBits >> 63) ? -0.0 : 0.0;

  const arm64_compat::FjcvtzsResult result = arm64_compat::fjcvtzs(source);
  if (rd != 31) m.regs[rd] = result.value;  // W writes zero-extend into X.
  if (result.invalid) fp->fpsr |= kFpsrIOC;
  if (result.fpsrInexact) fp->fpsr |= kFpsrIXC;
  if (flushed) fp->fpsr |= kFpsrIDC;
  const bool z = result.inexact || flushed;
  m.pstate = (m.pstate & ~kPstateNZCV) | (z ? (1ull << 30) : 0);
  m.pc += 4;
  return true;
}

// Apple implementation-defined system registers some cache code touches; emulated
// here because the host CPU has none of them.
bool emulate_sysreg(ucontext_t* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  memcpy(&insn, reinterpret_cast<void*>(m.pc), 4);
  if ((insn & 0xFFD00000) != 0xD5100000) return false;  // MSR/MRS (op0=2/3)
  bool read = insn & (1u << 21);
  uint32_t reg = (insn >> 5) & 0xFFFF;
  uint32_t rt = insn & 31;
  uint64_t value = 0;
  switch (reg) {
    case 0xF78D:  // S3_6_C15_C1_5: SPRR/TPRO permission (JIT write protect): no-op
    case 0xDE85:  // S3_3_C13_C0_5: TPIDR2_EL0 (SME) when the host lacks it
      break;
    case 0xE7D6:  // S3_4_C15_C10_6: ACNTPCT_EL0 -> CNTVCT
    case 0xE7D5:  // S3_4_C15_C10_5
      asm volatile("isb; mrs %0, cntvct_el0" : "=r"(value));
      break;
    default:
      return false;
  }
  if (read && rt != 31) m.regs[rt] = value;
  m.pc += 4;
  return true;
}

// Sends kDumpSignal to every thread of this process but `self`, one at a time so that their
// lines (the /proc/self/task enumeration turns the signal to them on the spot) do not mix.
void spread_dump_signal(int self) {
  int fd = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  char buf[4096];
  for (long n; fd >= 0 && (n = syscall(SYS_getdents64, fd, buf, sizeof buf)) > 0;) {
    for (long at = 0; at < n;) {
      // linux_dirent64: ino, off, reclen (u16 at 16), type, name (at 19)
      uint16_t len;
      memcpy(&len, buf + at + 16, 2);
      int tid = atoi(buf + at + 19);
      at += len;
      if (tid <= 0 || tid == self) continue;
      if (syscall(SYS_tgkill, syscall(SYS_getpid), tid, kDumpSignal) == 0) {
        struct timespec ts = {0, 20 * 1000 * 1000};
        nanosleep(&ts, nullptr);
      }
    }
  }
  if (fd >= 0) close(fd);
}

// kDumpSignal. The thread the process's signal reaches sends it on to each of the others,
// one at a time so that their lines do not mix, and then answers for itself.
void dump_guest_threads(siginfo_t* si, ucontext_t* uc) {
  int saved = errno;
  int self = static_cast<int>(gettid());
  if (si->si_code == SI_USER) spread_dump_signal(self);
  // Not current_thread() alone: on a thread that is not a guest thread (no alternate stack)
  // the frame-address probe could touch a guard page; g_tls_th is only set where it is valid.
  ThreadHost* th = g_tls_th;
  if (!th && vm::in_guest(uc->uc_mcontext.pc)) th = current_thread();
  ucontext_t* g = vm::in_guest(uc->uc_mcontext.pc) ? uc : th ? th->in_call : nullptr;
  if (!g) {
    logf("ikernel: thread %d (%s pid %d): not in guest code", self, g_exe_path, proc::self_pid());
  } else {
    auto& m = g->uc_mcontext;
    // The call the thread is waiting in, when trap.cpp set it: the thread dump of a stalled
    // program has to name the call, or every line says only "in a call".
    char what[96];
    if (th && th->cur_kind) {
      const bool mach = th->cur_kind == 2;
      const char* name = mach ? trap::mach_name(th->cur_num) : trap::bsd_name(th->cur_num);
      snprintf(what, sizeof what, "in a call %s %s (%d)", mach ? "mach" : "bsd", name ? name : "?",
               th->cur_num);
    } else {
      snprintf(what, sizeof what, "%s", g == uc ? "running" : "in a call");
    }
    logf("ikernel: thread %d (%s pid %d): %s pc %#llx lr %#llx x16 %lld x0 %#llx x1 %#llx x2 %#llx", self,
         g_exe_path, proc::self_pid(), what, (unsigned long long)m.pc,
         (unsigned long long)m.regs[30], (long long)m.regs[16], (unsigned long long)m.regs[0],
         (unsigned long long)m.regs[1], (unsigned long long)m.regs[2]);
    log_guest_frames(m.regs[29]);
  }
  errno = saved;
}

}  // namespace

void signals_dump_guest_threads() {
  int saved = errno;
  spread_dump_signal(static_cast<int>(gettid()));
  errno = saved;
}

// A program that has been making system calls and then makes none for this long is stuck:
// not sleeping on a timer (a timer wakeup is not a call, but a program that waits on one
// still takes the calls that re-arm it and that handle its wakeup), but waiting for
// something that never comes, or spinning in guest code forever. The dump names what each
// thread waits in; each process at most once every five minutes, so an idle daemon costs one
// dump and not one every second.
// --dump PROG[,PROG...][:SECONDS]: the programs' threads, every SECONDS (default 60) for as
// long as they run. A program that never goes silent -- one whose threads keep making calls
// in a loop -- is the case the silence watchdog cannot see, and the one where a thread dump
// says most.
static char g_dump_progs[256];
static int g_dump_period_ms = 60 * 1000;
static bool g_dump_any = false;  // --dump with no program: every program, one dump each

void signals_set_dump_program(const char* spec) {
  int sec = 0;
  {
    const char* colon = spec ? strchr(spec, ':') : nullptr;
    if (colon) {
      sec = atoi(colon + 1);
      size_t n = static_cast<size_t>(colon - spec);
      if (n >= sizeof g_dump_progs) n = sizeof g_dump_progs - 1;
      memcpy(g_dump_progs, spec, n);
      g_dump_progs[n] = 0;
    } else {
      snprintf(g_dump_progs, sizeof g_dump_progs, "%s", spec ? spec : "");
    }
  }
  if (sec >= 1) g_dump_period_ms = sec * 1000;
  g_dump_any = g_dump_progs[0] == 0 || strcmp(g_dump_progs, "all") == 0;
}

// Whether `base` is one of the --dump programs (a comma-separated list of names).
static bool dump_named(const char* base) {
  if (g_dump_any || !g_dump_progs[0]) return false;
  size_t n = strlen(base);
  for (const char* p = g_dump_progs; *p;) {
    const char* e = strchr(p, ',');
    size_t len = e ? static_cast<size_t>(e - p) : strlen(p);
    if (len == n && strncmp(p, base, n) == 0) return true;
    p += len + (e ? 1 : 0);
  }
  return false;
}

void signals_stall_watchdog() {
  constexpr int kSilenceSec = 20;
  constexpr int kFirstDumpAfterMs = 150 * 1000;  // every program: one dump, 150 s in
  constexpr int64_t kBetweenDumpsMs = 60 * 1000;  // and never two dumps within a minute
  static bool have_sample = false;
  static uint32_t last_traps = 0;
  static int64_t first_ms = -1;
  static int64_t last_change_ms = 0;
  static int64_t dumped_ms = -1;
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  const int64_t ms = static_cast<int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
  const uint32_t traps = trap::trap_count();
  if (!have_sample || traps != last_traps) {
    have_sample = true;
    last_traps = traps;
    last_change_ms = ms;
    if (first_ms < 0 && traps > 0) first_ms = ms;
    return;
  }
  if (traps == 0 || proc::self_pid() == 1 || !log_on(Log::kLoad)) return;
  if (dumped_ms >= 0 && ms - dumped_ms < kBetweenDumpsMs) return;
  const int silence = static_cast<int>((ms - last_change_ms) / 1000);
  const char* base = strrchr(g_exe_path, '/');
  base = base ? base + 1 : g_exe_path;
  bool named = dump_named(base);
  const char* why = nullptr;
  int period_ms = 0;
  if (named) {
    why = "asked for with --dump";
    period_ms = g_dump_period_ms;
  } else if (silence >= kSilenceSec) {
    why = "silent";
  } else if (g_dump_any && first_ms >= 0 && ms - first_ms >= kFirstDumpAfterMs) {
    why = "one dump of every program";
    period_ms = 24 * 3600 * 1000;
  }
  if (!why) return;
  if (period_ms == 0 && dumped_ms >= 0) return;  // a silent program: once per episode
  if (period_ms > 0 && dumped_ms >= 0 && ms - dumped_ms < period_ms) return;
  dumped_ms = ms;
  // g_exe_path, not proc::path_of: that one takes the process table's shared lock, and a guest
  // thread stuck in the kernel holding it would keep this timer thread from saying anything.
  char name[1024];
  snprintf(name, sizeof name, "%s", g_exe_path);
  if (silence >= kSilenceSec)
    ILOG(kLoad, "ikernel: pid %d (%s): no system call for %d s (%u so far, --dump %s): what its threads wait in:",
         proc::self_pid(), name, silence, static_cast<unsigned>(traps), base);
  else
    ILOG(kLoad, "ikernel: pid %d (%s): %u calls, last %d s ago (%s): what its threads wait in:",
         proc::self_pid(), name, static_cast<unsigned>(traps), silence, why);
  signals_dump_guest_threads();
}

extern "C" ThreadHost* idroid_thread_host_for_enter() {
  // Always prefer host TLS (set in thread_prepare): calling current_thread() from a
  // regular bionic pthread stack could probe its guard page at (sp & ~(256KiB - 1)).
  if (g_tls_th) return g_tls_th;
  return current_thread();
}

extern "C" void idroid_fast_svc_dispatch(ThreadHost* th, ucontext_t* uc) {
  call_enter(th, uc);
  trap::dispatch(uc);
  call_leave(th, uc);
}

extern "C" void idroid_signal_dispatch(int sig, siginfo_t* si, void* ctx) {
  auto* uc = static_cast<ucontext_t*>(ctx);
  uint64_t pc = uc->uc_mcontext.pc;
  if (sig == kDumpSignal) {
    dump_guest_threads(si, uc);
    return;
  }
  if (sig == kSuspendSignal) {
    // thread_suspend_port: in guest code the thread stands here; in a call the suspender
    // takes the call's registers (call_state); elsewhere (on the way in or out of a call)
    // the suspender sends again.
    ThreadHost* th = current_thread();
    if (th && vm::in_guest(pc)) stop_if_suspended(th, uc);
    return;
  }
  // A write into memory that is being made shareable: it waited, and goes again.
  if (sig == SIGSEGV && vm::write_held(reinterpret_cast<uint64_t>(si->si_addr))) return;
  // A write into a write-protected CoW snapshot range: restore writability and retry.
  if (sig == SIGSEGV && si->si_code == SEGV_ACCERR &&
      pc != reinterpret_cast<uint64_t>(si->si_addr) &&
      memobj::on_write_fault(reinterpret_cast<uint64_t>(si->si_addr))) return;
  if (!vm::in_guest(pc)) {
    // A fault in the kernel itself: report and die with the default action.
    logf("ikernel: host fault signal %d pc %#llx lr %#llx addr %#llx (%s)", sig, (unsigned long long)pc,
         (unsigned long long)uc->uc_mcontext.regs[30],
         (unsigned long long)reinterpret_cast<uint64_t>(si->si_addr), g_exe_path);
    // The instruction the kernel itself stopped on, and the number of the library function
    // that holds the pc: the two numbers a reader can look up without a phone's symbols.
    // Without them "host fault signal 4" says only that something in ikernel was refused.
    uint32_t own_insn = 0;
    memcpy(&own_insn, reinterpret_cast<void*>(pc), sizeof own_insn);
    logf("  ikernel stopped on insn %08x (%s)", own_insn, own_insn_kind(own_insn));
    // Host frame chain (symbolize with llvm-addr2line -e build/android/ikernel).
    uint64_t fp = uc->uc_mcontext.regs[29];
    for (int i = 0; i < 12 && fp && !(fp & 7); ++i) {
      uint64_t f[2];
      memcpy(f, reinterpret_cast<void*>(fp), 16);
      logf("  host frame %d %#llx", i, (unsigned long long)f[1]);
      if (f[0] <= fp) break;
      fp = f[0];
    }
    // kill -USR1 from a guest: a state dump was asked for, so the recorder goes with it.
    if (si->si_code <= 0) kevent::dump_recent();
    signal(sig, SIG_DFL);
    return;
  }
  switch (sig) {
    case SIGSYS: {
      ThreadHost* th = current_thread();
      if (th) call_enter(th, uc);
      trap::dispatch(uc);
      if (th) call_leave(th, uc);
      return;
    }
    case SIGILL: {
      // These come first, before the "is it in the guest?" question below, because the same
      // exception happens on both sides of the boundary and only one answer is right for
      // either. The kernel's own code and the guest's run on one CPU: a HINT it does not know
      // (NOP's neighbours, the PAC/AUT hints, BTI, or a slot a newer architecture filled) is a
      // no-op wherever it stands, and a system register it refuses (the PAuth keys, a counter,
      // a cache maintenance op) is one this kernel answers in software elsewhere. Treating
      // either as a fault of "the kernel itself" is what ended two boots at 0.3 s and 0.5 s.
      if (skip_hint(uc)) return;
      if (emulate_jscvt(uc) || emulate_pauth(uc) || emulate_sysreg(uc)) return;
      // A fork()ed child runs the parent's stack: a crash in it used to be reported under the
      // parent's name (`g_exe_path`), so 41 of one boot's crashes read as one process and hid
      // which programs actually stopped. Every report names the process that crashed.
      proc::path_of(proc::self_pid(), g_exe_path, sizeof g_exe_path);
      if (g_dump_wanted) kevent::dump_recent();
      // A signal the process raised itself (abort(), an uncaught C++ exception, a failing
      // assertion) has si_code <= 0, and it stops inside the C library's raise(): the
      // registers and the frames are the same in every process and say nothing. Its reason
      // is what the library left in __crash_info, said here, without the dump around it.
      if (si->si_code <= 0) {
        logf("ikernel: guest %s (pid %d) aborted: it raised the signal itself", g_exe_path, proc::self_pid());
        log_crash_messages();
        break;
      }
      crash_report(sig, si, uc, "illegal instruction");
      break;
    }
    case SIGTRAP:
      if (probe_hit(uc)) return;
      crash_report(sig, si, uc, "breakpoint (brk)");
      break;
    default:
      crash_report(sig, si, uc, "fault");
      break;
  }
  trap::guest_crashed(sig);
}

// --- Guest signal delivery. ------------------------------------------------------------
// What libpthread asks for is a signal in one of its own threads: abort() is
// __pthread_kill(thread_self, SIGABRT), raise() the same for the calling thread. The kernel
// answered "not implemented" and returned success, so the thread carried on after a failed
// assert -- and the log then showed a daemon that stopped for no reason it had stated.
//
// A guest thread is a host thread with a ThreadHost block, and its guest id is the port it
// holds in its TSD. So a signal aimed at a thread port is a signal aimed at a host thread,
// and the host delivers it with tgkill: the same thing the real one does, with the guest's
// own __crash_info left where libsystem_c wrote it.

namespace {

ThreadHost* live_find_guest_tid(int32_t guestTid) {
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (!th) continue;
    if (__atomic_load_n(&th->thread_port, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(guestTid)) return th;
  }
  return nullptr;
}

// A thread a process-wide signal can be handed to: any live one of this host process.
ThreadHost* live_any() {
  for (auto& slot : g_live) {
    ThreadHost* th = slot.load(std::memory_order_acquire);
    if (th) return th;
  }
  return nullptr;
}

// SIGABRT is the only signal delivered, and it is delivered as the program's own death:
// abort() never returns and no program installs a handler for it to continue.
bool is_self_abort(int sig) {
  return sig == SIGABRT;
}

}  // namespace

int deliver_signal(int linuxSig, int32_t guestTid) {
  if (!is_self_abort(linuxSig)) {
    // Not delivered on purpose: with sigaction and sigprocmask recording nothing, this kernel
    // cannot tell a signal the program would handle from one that should end it. Saying so is
    // better than killing a daemon that expected to live.
    ILOG(kMissing, "signal %d (guest thread %d): not delivered, only SIGABRT is", linuxSig, guestTid);
    return 0;
  }
  ThreadHost* th = guestTid > 0 ? live_find_guest_tid(guestTid) : live_any();
  if (!th) {
    // The thread has already ended (the pthread_kill of a dying thread): nobody to signal.
    ILOG(kMissing, "SIGABRT for guest thread %d: no such thread", guestTid);
    return 0;
  }
  proc::path_of(proc::self_pid(), g_exe_path, sizeof g_exe_path);
  ILOG(kTrap, "  SIGABRT delivered to guest thread %d (host tid %d) in %s", guestTid, th->host_tid,
       g_exe_path);
  // The thread's own handler runs where it stands. si_code > 0, so the report says the kernel
  // delivered it and prints the message libsystem_c left in __crash_info.
  if (syscall(SYS_tgkill, getpid(), th->host_tid, SIGABRT) != 0) return idroid::darwin::err(errno);
  return 0;
}

void probe_add(uint64_t addr, int hits, int reg, int64_t off, int64_t off2) {
  if (g_nprobes < 64) g_probes[g_nprobes++] = {addr, 0, 0, hits, false, false, reg, off, off2};
}

bool g_probes_on = false;
std::atomic<uint32_t> g_probe_traps{0};
uint32_t g_probe_after = 2000;  // --probe-after N: arm at the program's Nth trap
extern int g_npokes;
void probes_arm();
void probes_enable(bool on) {
  g_probes_on = on;
  g_probe_traps = 0;  // counted from this program's start
}
void probe_tick() {
  if (g_probes_on && (g_nprobes || g_npokes) && g_probe_traps.fetch_add(1) == g_probe_after) probes_arm();
}

// --poke ADDR=INSN: an instruction written over guest code (experiments before a patch
// goes into tools/fwprep/cache.go); applied with the probes.
struct Poke { uint64_t addr; uint32_t insn; };
Poke g_pokes[16];
int g_npokes = 0;
void poke_add(uint64_t addr, uint32_t insn) {
  if (g_npokes < 16) g_pokes[g_npokes++] = {addr, insn};
}

void probes_arm() {
  for (int k = 0; k < g_npokes; ++k)
    logf("ikernel: poke %#llx = %#x: %s", (unsigned long long)g_pokes[k].addr, g_pokes[k].insn,
         poke(g_pokes[k].addr, g_pokes[k].insn) ? "done" : "cannot write");
  for (int k = 0; k < g_nprobes; ++k) {
    Probe& p = g_probes[k];
    memcpy(&p.orig, reinterpret_cast<void*>(p.addr), 4);
    p.armed = poke(p.addr, kProbeBrk);
    logf("ikernel: probe %#llx (%#x): %s", (unsigned long long)p.addr, p.orig, p.armed ? "armed" : "cannot write");
  }
}

void install_signal_handlers() {
  struct sigaction sa{};
  sa.sa_sigaction = reinterpret_cast<void (*)(int, siginfo_t*, void*)>(idroid_signal_entry);
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
  sigemptyset(&sa.sa_mask);
  for (int s : {SIGSYS, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE})
    if (sigaction(s, &sa, nullptr) != 0) fatal("sigaction %d", s);
  sa.sa_flags |= SA_RESTART;
  if (sigaction(kDumpSignal, &sa, nullptr) != 0) fatal("sigaction %d", kDumpSignal);
  if (sigaction(kSuspendSignal, &sa, nullptr) != 0) fatal("sigaction %d", kSuspendSignal);
  dump_signal_mask(SIG_BLOCK);
}

void install_seccomp() {
  // Trap every syscall whose pc is in [4 GiB, 64 GiB): the guest's code.
  struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, static_cast<uint32_t>(vm::kGuestLo >> 32), 0, 2),
      BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, static_cast<uint32_t>(vm::kGuestHi >> 32), 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {sizeof f / sizeof f[0], f};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) fatal("no_new_privs");
  // TSYNC: every thread of the process gets the filter.
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0)
    fatal("seccomp: %s", strerror(errno));
}

}  // namespace idroid
