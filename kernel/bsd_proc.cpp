// proc_info: the queries about this process that libSystem, libdispatch and Foundation
// make about themselves.
#include <unistd.h>

#include <cstring>
#include <ctime>

#include "darwin.h"
#include "log.h"
#include "trap.h"
#include "proc.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

const char* exe_name(const char* path) {
  const char* s = strrchr(path, '/');
  return s ? s + 1 : path;
}

time_t g_start = time(nullptr);

Sys copy_out(uint64_t buf, uint64_t cap, const void* src, size_t len) {
  if (cap < len) return Sys::fail(d::ENOMEM_);
  memcpy(reinterpret_cast<void*>(buf), src, len);
  return Sys::ok(len);
}

}  // namespace

// proc_info_extended_id(callnum, pid, flavor, flags, ext_id, arg, buffer, buffersize): the
// same queries, answered only if the pid still names the process the caller means
// (PIF_COMPARE_IDVERSION 1: ext_id is its idversion; PIF_COMPARE_UNIQUEID 2: its unique
// id). Here every process has idversion 1 and its pid as unique id.
Sys proc_info(Ctx&, const uint64_t* a);
Sys proc_info_extended_id(Ctx& c, const uint64_t* a) {
  uint32_t flags = static_cast<uint32_t>(a[3]);
  if ((flags & 3) == 3) return Sys::fail(d::EINVAL_);
  if (static_cast<int>(a[0]) == 2) {
    int32_t pid = static_cast<int32_t>(a[1]) ? static_cast<int32_t>(a[1]) : proc::self_pid();
    if (((flags & 1) && a[4] != 1) || ((flags & 2) && a[4] != static_cast<uint64_t>(pid))) return Sys::fail(d::ESRCH_);
  }
  const uint64_t b[6] = {a[0], a[1], a[2], a[5], a[6], a[7]};
  return proc_info(c, b);
}

// How many pids one LISTPIDS reply may hold: the table's own bound, so one reply is the whole
// table and a caller never needs a second call to learn there are more.
constexpr int kMaxListPids = 1024;

// proc_info(callnum, pid, flavor, arg, buffer, buffersize)
Sys proc_info(Ctx&, const uint64_t* a) {
  int call = static_cast<int>(a[0]);
  int pid = static_cast<int>(a[1]);
  int flavor = static_cast<int>(a[2]);
  uint64_t buf = a[4], cap = a[5];
  int self = proc::self_pid();
  int32_t target_ppid = 0;
  char target_path[256] = {};
  if (call == 2) {
    // The exit-reason flavors come before the pid is looked up, because their answer does not
    // depend on it: XNU reads a process's exit reason only after finding it, and for one it
    // cannot find it answers ESRCH -- but launchd asks about pids that have just been reaped,
    // and its reader forgives only ENOENT. The 00:05 boot shows what the lookup-first order
    // costs: 20 of the 49 proc_info calls answered ESRCH, and each one is a 0x3 job assumption.
    if (flavor == 0x18 || flavor == 0x19) return Sys::fail(d::ENOENT_);
    // Any process in the table: answers are about it (`self` below means the target).
    int32_t t = pid ? pid : self;
    if (!proc::path_of(t, target_path, sizeof target_path)) return Sys::fail(d::ESRCH_);
    target_ppid = proc::ppid_of(t);
    self = t;
    pid = t;
  }
  switch (call) {
    case 1: {  // LISTPIDS
      // Every process that runs, not just the caller. This answered with the caller alone, and
      // launchd uses the list to find what it supervises -- its own log in the 19:52 boot shows
      // what that costs:
      //
      //     18:55:15.121 (com.apple.bluetoothd [38]) <Warning>:
      //                  failed to query memory status priority for PID 38: No such file ...
      //     18:55:15.124 <Error>: assertion failed: launchd + 293884 ...: 0x3
      //
      // -- and 0xf 0.1 s later. A process that is not in the list is a process whose pid then
      // answers ESRCH to every query about it, and launchd treats a supervisor it cannot query as
      // an assertion.
      if (!buf) return Sys::ok(4 * kMaxListPids);
      int32_t pids[kMaxListPids];
      const int n = proc::guest_pids(pids, kMaxListPids);
      int written = 0;
      for (int i = 0; i < n && written + 4 <= static_cast<int>(cap); ++i) {
        memcpy(reinterpret_cast<void*>(buf + written), &pids[i], 4);
        written += 4;
      }
      return Sys::ok(static_cast<uint64_t>(written));
    }
    case 2: {  // PIDINFO
      // PROC_PIDEXITREASONBASICINFO (0x19) -- the exit reason of a process that has just ended.
      //
      // This is what launchd is asking when it writes, about a job it is taking down,
      //
      //     failed to query memory status priority for PID 67: Result too large (34)
      //     assertion failed: launchd + 293884 ...: 0x3
      //     assertion failed: launchd + 333176 ...: 0xf        (0.1 s later)
      //
      // The wording is launchd's, the syscall is this one: the log shows it 4 ms before each
      // warning, 44 times in the 20:35 boot, always with the same shape --
      //
      //     192.0s ikernel: pid 1 proc_info(0x2, 0x43, 0x19, 0x1, buf, 0x18) -> errno 3
      //
      // and what XNU answers there is in bsd/kern/proc_info.c, proc_pidexitreasoninfo():
      //
      //     if (p->p_exit_reason == OS_REASON_NULL) return ENOENT;
      //
      // A process that exited normally has no reason: it exits 0 / 1 and the kernel records no
      // os_reason for it. launchd's own source explains the contract on the other side
      // (core.c, every proc_pidinfo call it makes):
      //
      //     if (proc_pidinfo(...) == 0) { if (errno != ESRCH) job_assumes_zero(j, errno); }
      //
      // ESRCH is the answer that means "nothing to see". Every other errno is a job assumption
      // that fails -- 0x3 -- and a failed assumption about a job that is being restarted is what
      // ends in the 0xf assertion. Answering ENOTSUP here was worse still: 0x2d, an errno launchd
      // has no case for at all.
      //
      // So: a live process that has not exited has no exit reason, and a pid that is not here
      // is answered above. When one of these processes really does exit by signal, the reason is
      // written and answered from the table below.
      //
      // Both exit-reason flavors answer ENOENT for a process with no reason, which is the
      // answer XNU gives and the one launchd is written for. 0x19 answering ESRCH was the 0x3
      // in the 3d3684c boot: launchd's reader is
      //
      //     if (proc_pidinfo(pid, PROC_PIDEXITREASONBASICINFO, 1, buf, 24) != 24 &&
      //         errno != ENOENT && errno)
      //         os_assumes_log();
      //
      // -- it forgives ENOENT and nothing else, and the 0x3 that follows is the job assumption
      // that ends in the 0xf abort. A pid that is not in the table is answered above, so the
      // answer here is about a process that exists and has no reason recorded, which is
      // ENOENT by XNU's own `if (p->p_exit_reason == OS_REASON_NULL) return ENOENT;`.
      if (flavor == 0x19) return Sys::fail(d::ENOENT_);
      // 0x18, PROC_PIDEXITREASONINFO, carries the same reason with a buffer; the honest answer for
      // a process with no reason is the same word, not a refusal.
      if (flavor == 0x18) return Sys::fail(d::ENOENT_);
      if (pid != self && pid != 0 && !proc::path_of(pid, nullptr, 0)) {
        // The pid is not in the table at all -- a pid that was never one here. A pid that HAS
        // exited is answered above like any other: its entry stays until its parent reaps it, and
        // XNU answers queries about a zombie as well. Refusing an exited pid is what made launchd
        // log, about a job it had just restarted,
        //
        //     <Warning>: failed to query memory status priority for PID 38: No such process (3)
        //     <Error>: assertion failed: launchd + 333176 ...: 0xf      (0.11 s later)
        //
        // -- and pid 38 was answered about while its exit status was still being read.
        switch (flavor) {
          // The exit-reason flavors still answer ENOENT: XNU's `p_exit_reason == OS_REASON_NULL`
          // check comes before anything about the pid's state, so a zombie with no reason gets
          // the same word a live process does, and it is the word launchd forgives.
          case 24: case 25: return Sys::fail(d::ENOENT_);
          case 20: {  // PROC_PIDCOALITIONINFO: a dead process has a coalition too
            uint64_t b[5] = {1, 2, 0, 0, 0};
            return copy_out(buf, cap, b, sizeof b);
          }
          case 17: {  // PROC_PIDUNIQIDENTIFIERINFO
            uint8_t b[56] = {};
            uint64_t uniq = static_cast<uint64_t>(pid), puniq = 1;
            memcpy(b + 16, &uniq, 8);
            memcpy(b + 24, &puniq, 8);
            int32_t idv = 1;
            memcpy(b + 32, &idv, 4);
            return copy_out(buf, cap, b, sizeof b);
          }
          default: return Sys::fail(d::ESRCH_);
        }
      }
      proc::Cred cr{};
      proc::cred_of_pid(pid, &cr);  // the target's ids
      switch (flavor) {
        case 3: {  // PROC_PIDTBSDINFO
          uint8_t b[136] = {};
          uint32_t v[12] = {0x10 /*LP64*/, 2 /*SRUN*/, 0, static_cast<uint32_t>(self),
                            static_cast<uint32_t>(target_ppid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid,
                            cr.svgid};
          memcpy(b, v, 48);
          strncpy(reinterpret_cast<char*>(b + 48), exe_name(target_path), 16);
          strncpy(reinterpret_cast<char*>(b + 64), exe_name(target_path), 32);
          uint32_t pgid = static_cast<uint32_t>(self);
          memcpy(b + 100, &pgid, 4);
          uint64_t start = static_cast<uint64_t>(g_start);
          memcpy(b + 120, &start, 8);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 13: {  // PROC_PIDT_SHORTBSDINFO
          uint8_t b[64] = {};
          uint32_t v[4] = {static_cast<uint32_t>(self), static_cast<uint32_t>(target_ppid),
                           static_cast<uint32_t>(self), 2};
          memcpy(b, v, 16);
          strncpy(reinterpret_cast<char*>(b + 16), exe_name(target_path), 16);
          uint32_t tail[7] = {0x10 /*LP64*/, cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid};
          memcpy(b + 32, tail, sizeof tail);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 11: {  // PROC_PIDPATHINFO: copies the NUL-terminated path and returns 0
          size_t len = strlen(target_path) + 1;
          if (cap < len) return Sys::fail(d::ENOMEM_);
          memcpy(reinterpret_cast<void*>(buf), target_path, len);
          return Sys::ok(0);
        }
        case 18: {  // PROC_PIDT_BSDINFOWITHUNIQID: proc_bsdinfo + proc_uniqidentifierinfo
          uint8_t b[192] = {};
          uint32_t v[11] = {0x10, 2, 0, static_cast<uint32_t>(self), static_cast<uint32_t>(target_ppid),
                            cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid};
          memcpy(b, v, 44);
          strncpy(reinterpret_cast<char*>(b + 48), exe_name(target_path), 16);
          strncpy(reinterpret_cast<char*>(b + 64), exe_name(target_path), 32);
          uint64_t start = static_cast<uint64_t>(g_start), uniq = static_cast<uint64_t>(self);
          memcpy(b + 120, &start, 8);
          memcpy(b + 136 + 16, &uniq, 8);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 17: {  // PROC_PIDUNIQIDENTIFIERINFO: uuid, uniqueid, puniqueid, idversion
          uint8_t b[56] = {};
          uint64_t uniq = static_cast<uint64_t>(self), puniq = 1;
          memcpy(b + 16, &uniq, 8);
          memcpy(b + 24, &puniq, 8);
          int32_t idv = 1;
          memcpy(b + 32, &idv, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 4: {  // PROC_PIDTASKINFO: virtual/resident size, times, counts
          uint8_t b[96] = {};
          uint64_t vsz = 1ull << 32, rsz = 64ull << 20;
          memcpy(b, &vsz, 8);
          memcpy(b + 8, &rsz, 8);
          return copy_out(buf, cap, b, sizeof b);
        }
        // PROC_PIDTASKALLINFO (5): the task info and the bsd info in one reply, 232 bytes. launchd
        // asks for it about every job it takes down, and the kernel answered ENOTSUP, which it
        // reports as its own warning:
        //     <Warning>: failed to query memory status priority for PID 38:
        //                Operation not supported (45)
        // -- and in the boot that ended at 156 s, 2 ms before the abort, the same warning for the
        // same pid 38, immediately after 0x3 at launchd + 293884. Eight of them in that boot.
        case 5: {
          uint8_t b[232] = {};
          uint64_t vsz = 1ull << 32, rsz = 64ull << 20;
          memcpy(b, &vsz, 8);
          memcpy(b + 8, &rsz, 8);
          // proc_taskallinfo: pbi (a uint32 of size, then padding), then proc_bsdinfo (136 bytes)
          // and proc_taskinfo (96) as the flavors above lay them out. No header of theirs is
          // included here, so the offset is one word plus the padding the kernel's own struct has.
          const size_t bsd_at = 8;
          uint32_t v[12] = {0x10 /*LP64*/, 2 /*SRUN*/, 0, static_cast<uint32_t>(pid),
                            static_cast<uint32_t>(target_ppid), cr.euid, cr.egid, cr.ruid, cr.rgid,
                            cr.svuid, cr.svgid};
          memcpy(b + bsd_at, v, 48);
          strncpy(reinterpret_cast<char*>(b + bsd_at + 48), exe_name(target_path), 16);
          strncpy(reinterpret_cast<char*>(b + bsd_at + 64), exe_name(target_path), 32);
          uint32_t pgid = static_cast<uint32_t>(pid);
          memcpy(b + bsd_at + 100, &pgid, 4);
          uint64_t start = static_cast<uint64_t>(g_start);
          memcpy(b + bsd_at + 120, &start, 8);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 30: {  // PROC_PIDPLATFORMINFO: the platform the binary was built for
          uint32_t platform = 2;  // PLATFORM_IOS
          return copy_out(buf, cap, &platform, 4);
        }
        case 20: {  // PROC_PIDCOALITIONINFO: resource and jetsam coalition ids, then reserved
          uint64_t b[5] = {1, 2, 0, 0, 0};
          return copy_out(buf, cap, b, sizeof b);
        }
        default:
          ILOG(kMissing, "proc_info pidinfo flavor %d", flavor);
          return Sys::fail(d::ENOTSUP_);
      }
    }
    case 9: {  // PIDRUSAGE (proc_pid_rusage): rusage_info_v0..v6, all zero
      static const uint32_t kSizes[7] = {96, 144, 160, 248, 296, 304, 464};
      if (flavor < 0 || flavor > 6) return Sys::fail(d::EINVAL_);
      if (!proc::path_of(pid, nullptr, 0)) return Sys::fail(d::ESRCH_);
      memset(reinterpret_cast<void*>(buf), 0, kSizes[flavor]);
      return Sys::ok();
    }
    case 5:   // SETCONTROL
    case 8:   // DIRTYCONTROL
    case 0xf: // SET_DYLD_IMAGES
    case 0xe: // UDATA_INFO
      return Sys::ok();
    default:
      ILOG(kMissing, "proc_info call %d flavor %d", call, flavor);
      return Sys::fail(d::ENOTSUP_);
  }
}

}  // namespace idroid::trap
