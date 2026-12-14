#include "trap.h"

#include <atomic>
#include <signal.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

#include "gen/trap_names.inc"
#include "log.h"
#include "signals.h"
#include "proc.h"

namespace idroid::trap {
namespace {

// The last calls a process made (see the ring in trap()): what it was doing when it stopped.
// Written and read on the one host thread that runs the guest process, so no lock.
constexpr int kRing = 24;
struct Rec {
  int num;         // the syscall number
  int err;         // what the kernel answered: 0, or an errno
  uint64_t a[4];   // its first four arguments
  uint64_t result;
  bool known;      // false: a number bsd_name() has no name for (an unimplemented call)
};
struct Ring { Rec recs[kRing]; int next; };
Ring& calls_ring() {
  static thread_local Ring ring;
  return ring;
}

// The guest's return addresses: lr, then the frame-pointer chain (frames are in guest
// memory, which is this process's memory).
void log_frames(int tid, const ucontext_t* uc) {
  char buf[1024];
  int n = snprintf(buf, sizeof buf, "[%d]   from %#llx lr %#llx", tid, (unsigned long long)uc->uc_mcontext.pc,
                   (unsigned long long)uc->uc_mcontext.regs[30]);
  uint64_t fp = uc->uc_mcontext.regs[29];
  for (int i = 0; i < 24 && fp && !(fp & 7) && fp >= 0x100000000ull && fp < 0x1000000000ull; ++i) {
    uint64_t f[2];
    memcpy(f, reinterpret_cast<void*>(fp), 16);
    if (f[1] == 0) break;
    n += snprintf(buf + n, sizeof buf - n, " %#llx", (unsigned long long)(f[1] & 0xffffffffffull));
    if (n >= static_cast<int>(sizeof buf) - 24 || f[0] <= fp) break;
    fp = f[0];
  }
  logf("%s", buf);
}

}  // namespace

const char* bsd_name(int n) {
  if (n >= 0 && n < static_cast<int>(sizeof gen::kBsd / sizeof gen::kBsd[0]) && gen::kBsd[n].name)
    return gen::kBsd[n].name;
  return "?";
}
const char* mach_name(int n) {
  if (n >= 0 && n < static_cast<int>(sizeof gen::kMach / sizeof gen::kMach[0]) && gen::kMach[n].name)
    return gen::kMach[n].name;
  return "?";
}

void dispatch(ucontext_t* uc) {
  // Probes go in once the program is past its start (dyld maps over the cache's pages).
  probe_tick();
  Ctx c{uc, current_thread()};
  uint64_t* x = c.x();
  uint64_t num = x[16];
  if (num == 0x80000000ull) {  // platform call
    switch (static_cast<uint32_t>(x[3])) {
      case 2:  // set cthread: the guest's thread pointer, which its code reads from x18
        // The register ITSELF is never touched from here, and that is the whole point of this
        // comment: this kernel is entered from EL0 with SPSel=0, and writing TPIDRRO_EL0 from
        // that path raises an exception into this kernel's own handler, which sees "not in
        // guest" and ends the process. Two such writes ("msr tpidrro_el0, x18", encoded
        // d51bd072) each killed a boot 0.5 s in, before launchd's first instruction -- the
        // one in entry.S, and then this one, which the log named by its instruction.
        // Nothing needs the register: the loader rewrites every "mrs xN, tpidrro_el0" in the
        // shared cache and in dyld to "mov xN, x18" (25 and 22 sites, said in this log), so
        // guest code reads x18, and x18 is what this sets.
        if (c.th) c.th->tsd = x[0];
        x[18] = x[0];
        break;
      case 3: {
        // From the register, not from x18: x18 is not callee-saved in Darwin's ABI and a
        // library built without -ffixed-x18 writes over it (UIKit's toolchain does not fix it).
        // The copy here then holds whatever that library left, and the first reader of it
        // crashes -- which is one address for every process that reads its TSD through the
        // same library (0x20cf6aa34, nine daemons in a boot).
        // Only this kernel's own copy. Reading TPIDRRO_EL0 from here is as wrong as writing
        // it: the read either faults on the same path or returns an EL1 value that a guest
        // can never be, and the guest then dies on its first thread-pointer access (one pc,
        // 0x20cf6aa34, for nine daemons in a boot -- what the read was supposed to explain).
        // x18 is the guest's copy, and the loader has rewritten the cache's reads to use it.
        uint64_t tsd = c.th ? c.th->tsd : x[18];
        if (tsd) x[18] = tsd;   // and put the register's value back where the guest looks
        x[0] = tsd;
        break;
      }
      default:
        ILOG(kMissing, "platform call %llu", (unsigned long long)x[3]);
        break;
    }
    return;
  }
  if (static_cast<int64_t>(num) < 0) {
    int n = static_cast<int>(-static_cast<int64_t>(num));
    uint64_t a[9];
    for (int i = 0; i < 9; ++i) a[i] = x[i];
    ILOG(kEnter, "[%d] > mach %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)", c.th ? c.th->host_tid : 0, mach_name(n),
         (unsigned long long)x[0], (unsigned long long)x[1], (unsigned long long)x[2],
         (unsigned long long)x[3], (unsigned long long)x[4], (unsigned long long)x[5]);
    if (log_on(Log::kTrap) && log_on(Log::kCaller)) log_frames(c.th ? c.th->host_tid : 0, uc);
    uint64_t kr = mach(c, n, a);
    ILOG(kTrap, "[%d] mach %s(%#llx, %#llx, %#llx, %#llx) = %#llx", c.th ? c.th->host_tid : 0,
         mach_name(n), (unsigned long long)a[0], (unsigned long long)a[1],
         (unsigned long long)a[2], (unsigned long long)a[3], (unsigned long long)kr);
    x[0] = kr;
    return;
  }
  int n = static_cast<int>(num);
  uint64_t a[9];
  if (n == 0) {
    n = static_cast<int>(x[0]);
    for (int i = 0; i < 8; ++i) a[i] = x[i + 1];
    a[8] = 0;
  } else {
    for (int i = 0; i < 9; ++i) a[i] = x[i];
  }
  ILOG(kEnter, "[%d] > %s(%#llx, %#llx, %#llx, %#llx)", c.th ? c.th->host_tid : 0, bsd_name(n),
       (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2], (unsigned long long)a[3]);
  if (log_on(Log::kTrap) && log_on(Log::kCaller)) log_frames(c.th ? c.th->host_tid : 0, uc);
  // The last calls a process made before it stopped. launchd stops on an assertion of its own
  // (launchd + 333176 : 0xf) that names no call, and there are no symbols -- but the calls it made
  // on its last breath say what it was waiting on, and every one the kernel answered with an error
  // is where the two sides stopped agreeing. The same ring serves every process: the one that
  // ends with a failing status prints it (see proc::on_exit), which is how a daemon that decides
  // to exit says which of its calls the kernel would not answer.
  const bool pid1 = proc::self_pid() == 1;
  Ring& ring = calls_ring();
  const int slot = ring.next++ % kRing;
  {
    Rec& rec = ring.recs[slot];
    rec.num = n;
    for (int i = 0; i < 4; ++i) rec.a[i] = a[i];
    rec.err = 0; rec.result = 0;
    rec.known = bsd_name(n) != nullptr;
  }
  Sys r = bsd(c, n, a);
  {
    Rec& rec = ring.recs[slot];
    rec.err = r.err; rec.result = r.v0;
    // The calls pid 1 was refused, with all their arguments in the log as they happen: the ring
    // below is printed only when it aborts, and by then twenty calls have pushed the ones that
    // matter out of it. "Operation not supported (45)" in launchd's own log names no call; this
    // names the call and its arguments, which is the difference between a warning and a lead.
    if (pid1 && r.err) {
      logf("ikernel: pid 1 %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx) -> errno %d",
           bsd_name(n) ? bsd_name(n) : "(no name)", (unsigned long long)a[0], (unsigned long long)a[1],
           (unsigned long long)a[2], (unsigned long long)a[3], (unsigned long long)a[4],
           (unsigned long long)a[5], r.err);
    }
  }
  ILOG(kTrap, "[%d] %s(%#llx, %#llx, %#llx, %#llx) = %s%#llx", c.th ? c.th->host_tid : 0,
       bsd_name(n), (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2],
       (unsigned long long)a[3], r.err ? "errno " : "",
       (unsigned long long)(r.err ? static_cast<uint64_t>(r.err) : r.v0));
  constexpr uint64_t kCarry = 1ull << 29;
  if (r.err) {
    x[0] = static_cast<uint64_t>(r.err);
    uc->uc_mcontext.pstate |= kCarry;
  } else {
    x[0] = r.v0;
    x[1] = r.v1;
    uc->uc_mcontext.pstate &= ~kCarry;
    // The host's errno is this kernel's, not the guest's: anything that failed here (an open of a
    // file that is not there, a read that ran off the end) leaves it set, and a guest library that
    // reads errno after a call that succeeded then reports a failure that never happened. That is
    // exactly how launchd's "failed to query memory status priority ... (2)" carried a different
    // number in every boot. Cleared on success, so what a guest reads is what its own call did.
    errno = 0;
  }
}

void guest_crashed(int sig) {
  logf("ikernel: guest process ends on signal %d", sig);
  proc::on_exit(proc::linux_signal_to_darwin(sig));
  signal(sig, SIG_DFL);
  raise(sig);  // the parent's wait sees the signal
  _exit(128 + sig);
}

void dump_pid1_ring() { dump_calls_ring("pid 1"); }

bool calls_ring_has_refusal() {
  Ring& ring = calls_ring();
  const int count = ring.next < kRing ? ring.next : kRing;
  for (int i = 0; i < count; ++i)
    if (ring.recs[(ring.next + kRing - count + i) % kRing].err) return true;
  return false;
}

void dump_calls_ring(const char* who) {
  Ring& ring = calls_ring();
  const int count = ring.next < kRing ? ring.next : kRing;
  logf("  %s's last %d calls, oldest first (n, arguments, answer):", who, count);
  for (int i = 0; i < count; ++i) {
    const Rec& r = ring.recs[(ring.next + kRing - count + i) % kRing];
    const char* name = bsd_name(r.num);
    logf("    %s %#llx %#llx %#llx %#llx -> %s%#llx", name ? name : "(no name for this number)",
         (unsigned long long)r.a[0], (unsigned long long)r.a[1], (unsigned long long)r.a[2],
         (unsigned long long)r.a[3], r.err ? "errno " : "", (unsigned long long)(r.err ? r.err : r.result));
  }
}

}  // namespace idroid::trap
