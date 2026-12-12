// Policy, accounting and diagnostics calls: jetsam (memorystatus), coalitions, personas,
// I/O policy, work intervals, ledgers, audit sessions, stackshots... They configure
// kernel subsystems that do not exist here; each answers what a system with the feature
// idle would answer.
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <sys/syscall.h>
#include <fcntl.h>

#include <atomic>
#include <cstring>

#include "darwin.h"
#include "ipc.h"
#include "log.h"
#include "proc.h"
#include "shm.h"
#include "trap.h"
#include "gen/trap_names.inc"

namespace idroid::trap {
namespace {

using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }

std::atomic<uint64_t> g_next_coalition{100};

// Personas (usermanagerd registers them; others look them up). Kept in the shared arena so
// every process sees the same set; no process is ever in a persona (PIDINFO/GET: ESRCH).
struct PersonaTable {
  shm::Lock lock;
  uint32_t next_id;
  int n;
  uint8_t info[64][348];  // struct kpersona_info
};
PersonaTable* g_personas;

void persona_fill(uint8_t* info, uint32_t id, int32_t type, uint32_t uid, const char* name) {
  memset(info, 0, 348);
  uint32_t v = 2;  // PERSONA_INFO_V2
  memcpy(info, &v, 4);
  memcpy(info + 4, &id, 4);
  memcpy(info + 8, &type, 4);
  memcpy(info + 12, &uid, 4);   // gid
  memcpy(info + 84, &uid, 4);   // gmuid
  snprintf(reinterpret_cast<char*>(info + 88), 256, "%s", name);
  memcpy(info + 344, &uid, 4);  // uid
}

PersonaTable* personas() {
  if (!g_personas) {
    g_personas = static_cast<PersonaTable*>(proc::shared_slot("personas", sizeof(PersonaTable)));
    // What a set-up device has before anything asks: the mobile user's personal persona
    // (every process runs in it here) and the system proxy persona launchd looks up.
    shm::Hold h(g_personas->lock);
    if (g_personas->n == 0) {
      persona_fill(g_personas->info[0], 1000, 5 /*PERSONA_DEFAULT*/, 501, "mobile");
      persona_fill(g_personas->info[1], 1001, 6 /*PERSONA_SYSTEM_PROXY*/, 0, "systemproxy");
      g_personas->n = 2;
      g_personas->next_id = 2;
    }
  }
  return g_personas;
}

// Fileports: a descriptor sent in a Mach message (xpc_fd_create). The sender keeps a
// duplicate at a high descriptor; another process takes it over with pidfd_getfd (or, if
// that is refused, reopens it through /proc, which works for files).
struct Fileport { int32_t host_pid; int32_t fd; };
struct FileportTable {
  shm::Lock lock;
  uint32_t n;
  Fileport f[4096];
};
FileportTable* fileports() {
  static FileportTable* t;
  if (!t) t = static_cast<FileportTable*>(proc::shared_slot("fileports", sizeof(FileportTable)));
  return t;
}

Sys fileport_makeport(int fd, uint64_t name_out) {
  FileportTable* t = fileports();
  if (!t) return Sys::fail(d::ENOMEM_);
  int keep = fcntl(fd, F_DUPFD_CLOEXEC, 2000);
  if (keep < 0) return Sys::fail(d::err(errno));
  uint32_t idx;
  {
    shm::Hold h(t->lock);
    idx = t->n++ % 4096;
    t->f[idx] = {static_cast<int32_t>(getpid()), keep};
  }
  uint32_t name = ipc::kobject_port(mig::Kobj::kFileport, idx);
  memcpy(gp<uint8_t>(name_out), &name, 4);
  return Sys::ok(0);
}

Sys fileport_makefd(uint32_t name) {
  uint64_t idx = 0;
  if (ipc::kobject_of(name, &idx) != mig::Kobj::kFileport) return Sys::fail(d::EINVAL_);
  FileportTable* t = fileports();
  Fileport fp;
  {
    shm::Hold h(t->lock);
    fp = t->f[idx % 4096];
  }
  int fd = -1;
  if (fp.host_pid == getpid()) {
    fd = fcntl(fp.fd, F_DUPFD, 0);
  } else {
    int pfd = static_cast<int>(syscall(SYS_pidfd_open, fp.host_pid, 0));
    if (pfd >= 0) {
      fd = static_cast<int>(syscall(SYS_pidfd_getfd, pfd, fp.fd, 0));
      close(pfd);
    }
    if (fd < 0) {
      char p[64];
      snprintf(p, sizeof p, "/proc/%d/fd/%d", fp.host_pid, fp.fd);
      fd = open(p, O_RDWR);
      if (fd < 0) fd = open(p, O_RDONLY);
    }
  }
  if (fd < 0) {
    ILOG(kMissing, "fileport_makefd: pid %d fd %d: %s", fp.host_pid, fp.fd, strerror(errno));
    return Sys::fail(d::err(errno));
  }
  return Sys::ok(static_cast<uint64_t>(fd));
}

Sys persona_call(const uint64_t* a) {
  // persona(operation, flags, kpersona_info* info, uid_t* id, size_t* idlen, char* path)
  uint32_t op = static_cast<uint32_t>(a[0]);
  PersonaTable* t = personas();
  if (!t) return Sys::fail(d::ENOMEM_);
  // The process an operation is about: the caller, a pid (PIDINFO) or an audit token's.
  int32_t about = proc::self_pid();
  if (op == 6 && a[3]) memcpy(&about, gp<uint8_t>(a[3]), 4);
  if (op == 10 && a[3]) memcpy(&about, gp<uint8_t>(a[3]) + 20, 4);
  // pid 0 is "the caller", the way kpersona_pidinfo's callers use it: the kernel reads the pid
  // the caller passes, and launchd passes 0 for itself.
  if (about == 0) about = proc::self_pid();
  uint32_t current = proc::persona_of_pid(about);
  // A process that has adopted no persona still runs under the default one (1000, "mobile"),
  // which is what the kernel means by a proc's persona when nobody set one: kpersona_pidinfo
  // answers the default rather than ESRCH. Every process here is in it.
  constexpr uint32_t kDefaultPersona = 1000;
  if (current == proc::kNoPersona) current = kDefaultPersona;
  shm::Hold h(t->lock);
  auto id_of = [&](int i) { uint32_t v; memcpy(&v, t->info[i] + 4, 4); return v; };
  auto type_of = [&](int i) { int32_t v; memcpy(&v, t->info[i] + 8, 4); return v; };
  switch (op) {
    case 1: case 2: {  // ALLOC, PALLOC
      if (!a[2] || t->n >= 64) return Sys::fail(d::EINVAL_);
      uint8_t info[348];
      memcpy(info, gp<uint8_t>(a[2]), sizeof info);
      uint32_t id;
      memcpy(&id, info + 4, 4);
      if (id == 0 || id == 0xffffffffu) id = 1000 + t->next_id++;  // PERSONA_ID_NONE: kernel picks
      memcpy(info + 4, &id, 4);
      memcpy(t->info[t->n++], info, sizeof info);
      if (a[3]) memcpy(gp<uint8_t>(a[3]), &id, 4);
      ILOG(kLoad, "persona alloc id %u type %d", id, type_of(t->n - 1));
      return Sys::ok(0);
    }
    case 3: {  // DEALLOC (id*)
      uint32_t id = 0;
      if (a[3]) memcpy(&id, gp<uint8_t>(a[3]), 4);
      for (int i = 0; i < t->n; ++i)
        if (id_of(i) == id) { memmove(t->info[i], t->info[i + 1], 348 * (t->n - i - 1)); --t->n; return Sys::ok(0); }
      return Sys::fail(d::ESRCH_);
    }
    case 4: case 6: case 10: {  // GET (own id), PIDINFO (pid*), PIDINFO by audit token
      for (int i = 0; i < t->n; ++i) {
        if (id_of(i) != current) continue;
        if (op == 4 && a[3]) memcpy(gp<uint8_t>(a[3]), &current, 4);
        if (op != 4 && a[2]) memcpy(gp<uint8_t>(a[2]), t->info[i], 348);
        return Sys::ok(0);
      }
      return Sys::fail(d::ESRCH_);  // no persona, or it is gone
    }
    case 5: {  // INFO (id*, 0: the caller's) -> info
      uint32_t id = 0;
      if (a[3]) memcpy(&id, gp<uint8_t>(a[3]), 4);
      if (!id) id = current;
      for (int i = 0; i < t->n; ++i)
        if (id_of(i) == id) { if (a[2]) memcpy(gp<uint8_t>(a[2]), t->info[i], 348); return Sys::ok(0); }
      return Sys::fail(d::ESRCH_);
    }
    case 7: case 9: {  // FIND (by name/uid in info), FIND_BY_TYPE (info->persona_type)
      int32_t want_type = -1;
      if (op == 9 && a[2]) memcpy(&want_type, gp<uint8_t>(a[2]) + 8, 4);
      uint64_t cap = 0;
      if (a[4]) memcpy(&cap, gp<uint8_t>(a[4]), 8);
      uint64_t found = 0;
      for (int i = 0; i < t->n; ++i) {
        if (op == 9 && type_of(i) != want_type) continue;
        if (a[3] && found < cap) { uint32_t id = id_of(i); memcpy(gp<uint8_t>(a[3]) + 4 * found, &id, 4); }
        ++found;
      }
      if (a[4]) memcpy(gp<uint8_t>(a[4]), &found, 8);
      return Sys::ok(0);
    }
    default:
      ILOG(kMissing, "persona op %u", op);
      return Sys::fail(d::ENOTSUP_);
  }
}



}  // namespace

bool misc_call(Ctx& c, int n, const uint64_t* a, Sys* out) {
  switch (n) {
    case B_memorystatus_control: {
      // (command, pid, flags, buffer, buffersize) -- memorystatus_control on a job.
      //
      // The commands that read a process's memory status are the ones launchd makes about every
      // job it is about to end, and answering them with a bare ok(0) hands it a reply it did not
      // ask for. Its own log is the record, in the 19:52 boot:
      //
      //     18:55:15.121 (user/501/com.apple.bluetoothd [38]) <Warning>:
      //                  failed to query memory status priority for PID 38:
      //                  No such file or directory (2)
      //     18:55:15.124 <Error>: assertion failed: launchd + 293884 ...: 0x3
      //     18:55:15.224 <Error>: assertion failed: launchd + 333176 ...: 0xf
      //
      // Every process here is of one kind (interactive, freshly launched) and is not a jetsam
      // candidate, so the answer is the same for all of them and is written where the caller
      // asked for it: 4 bytes of flags.
      //
      // (command, pid, flags, buffer, buffersize) -- five arguments, as XNU's
      // memorystatus_control. This read the buffer out of the flags slot and the size out of
      // the buffer slot, so every command that copies something out read a call's third word
      // as an address: a small integer there is the ERANGE (34) that launchd reports, and a
      // capability-sized one would have been a write to whatever it named.
      uint32_t cmd = static_cast<uint32_t>(a[0]);
      uint64_t pid_arg = a[1], buf = a[3], cap = a[4];
      switch (cmd) {
        case 1: {  // GET_PRIORITY_LIST
          // A memorystatus_priority_entry_t, which XNU's get_priority_list returns whole and
          // returns the count of. This answered zero bytes, and launchd's reader of a single
          // pid's entry treats that as a failure -- it takes only `sizeof(entry)` (24) as
          // success and otherwise reports the errno that was already set, which after the
          // coalition call before it is ERANGE (34) whatever happened here. That is the
          // "failed to query memory status priority for PID 59: Result too large (34)" in the
          // boot logs, and the job assumption it fails (0x3) is the one that ends in the 0xf
          // abort 155 s in.
          //
          // One entry, as XNU builds it: the pid, its effective priority, its user data, its
          // active memory limit in MB, and its state flags. Every process here is interactive
          // and freshly launched, so the priority is the foreground band and nothing is
          // suspended or frozen.
          struct Entry {
            int32_t pid, priority;
            uint64_t user_data;
            int32_t limit;
            uint32_t state;
          };
          constexpr size_t kEntry = sizeof(Entry);  // 24, XNU's memorystatus_priority_entry_t
          auto fill = [](Entry& e, int32_t pid) {
            e.pid = pid;
            e.priority = 10;  // JETSAM_PRIORITY_FOREGROUND
            e.user_data = 0;
            e.limit = 0;  // "the default per-process limit", which is what <= 0 means
            e.state = 0;
          };
          if (pid_arg) {
            // One pid's entry, and its size as the answer -- XNU's list_size here is
            // `sizeof(entry) * 1`, and 24 is the number launchd checks for.
            if (!buf) { *out = Sys::ok(kEntry); return true; }
            if (cap < kEntry) { *out = Sys::fail(d::EINVAL_); return true; }
            Entry e{};
            fill(e, static_cast<int32_t>(pid_arg));
            memcpy(gp<uint8_t>(buf), &e, kEntry);
            *out = Sys::ok(kEntry);
            return true;
          }
          // Every process. A null buffer asks only how many bytes they would take.
          int32_t pids[512];
          const int n = proc::guest_pids(pids, 512);
          if (!buf) {
            *out = Sys::ok(static_cast<uint64_t>(kEntry) * static_cast<uint64_t>(n));
            return true;
          }
          // Each process, in pid order, as far as the buffer holds.
          size_t written = 0;
          for (int i = 0; i < n && written + kEntry <= cap; ++i) {
            Entry e{};
            fill(e, pids[i]);
            memcpy(gp<uint8_t>(buf) + written, &e, kEntry);
            written += kEntry;
          }
          *out = Sys::ok(written);
          return true;
        }
        case 3:   // GET_SNAPSHOT: no snapshot is kept
          *out = Sys::ok(0);
          return true;
        case 2:   // SET_PRIORITY_PROPERTIES: whatever the caller asked for is fine here
          ILOG(kTrap, "  memorystatus_control cmd %u pid %llu", cmd, (unsigned long long)pid_arg);
          *out = Sys::ok(0);
          return true;
        case 4: {  // GET_PRESSURE_STATUS
          // XNU's memorystatus_cmd_get_pressure_status writes no buffer at all: it sets the
          // return value to 1 when the system is under pressure and 0 when it is not
          // (`*retval = (kVMPressureNormal != memorystatus_vm_pressure_level) ? 1 : 0`), and
          // pressure here is always normal.
          *out = Sys::ok(0);
          return true;
        }
        default:
          ILOG(kTrap, "  memorystatus_control cmd %u pid %llu", cmd, (unsigned long long)pid_arg);
          *out = Sys::ok(0);
          return true;
      }
    }
    case B_memorystatus_get_level:
      if (a[0]) { int32_t lvl = 80; memcpy(gp<uint8_t>(a[0]), &lvl, 4); }
      *out = Sys::ok();
      return true;
    case B_record_system_event: {
      // (type, subsystem, event, payload) -- XNU's bsd/kern/sys_record_event.c:
      //
      //     entitled = IOCurrentTaskHasEntitlement(SYSTEM_EVENT_ENTITLEMENT);
      //     if (!entitled) { error = EPERM; goto done; }
      //     copyinstr(uap->event, event, ...); copyinstr(uap->payload, payload, ...);
      //     record_system_event_no_varargs(...);
      //
      // The launchd in these logs calls it 64 times a boot and this answered ENOSYS (78),
      // which is the one errno it treats as "the kernel does not have this syscall" -- and
      // 64 is also how many times "+ 293884 : 0x3" is written. The event strings are copied
      // in and then dropped: there is no system event log to write to here, and the caller
      // reads success as "recorded", which is true in the only sense that matters to it --
      // nothing failed.
      char ev[64], pl[64];
      for (int k = 0; k < 2; ++k) {
        char* dst = k ? pl : ev;
        size_t cap = sizeof ev;
        const uint64_t ua = a[k + 2];
        if (!ua) { dst[0] = 0; continue; }
        size_t i = 0;
        for (; i + 1 < cap; ++i) {
          char ch;
          memcpy(&ch, gp<uint8_t>(ua + i), 1);
          if (!ch) break;
          dst[i] = ch;
        }
        dst[i] = 0;
      }
      ILOG(kTrap, "  record_system_event type %llu subsystem %llu event %s",
           (unsigned long long)a[0], (unsigned long long)a[1], ev);
      *out = Sys::ok(0);
      return true;
    }
    case B_proc_rlimit_control:
    case B_process_policy:
    case B_proc_uuid_policy:
    case B_usrctl:
    case B_ledger:
    case B_vfs_purge:
    case B_sfi_ctl:
    case B_sfi_pidctl:
    case B_system_override:
    case B_telemetry:
    case B_log_data:
    case B_debug_syscall_reject:
    case B_debug_syscall_reject_config:
    case B_coalition_ledger:
    case B_objc_bp_assist_cfg_np:
    case B_pid_shutdown_sockets:
    case B_auditon:
    case B_setaudit_addr:
    case B_audit_session_join:
      *out = Sys::ok(0);
      return true;
    case B_work_interval_ctl: {
      // (operation, id, arg, len). Work intervals tell the scheduler about deadlines;
      // nothing is scheduled by them here. They exist as objects: a joinable one is a
      // port (libdispatch's workgroups are made of it and refuse a null one) that
      // remembers the flags it was created with.
      const uint32_t op = static_cast<uint32_t>(a[0]);
      struct CreateParams { uint64_t id; uint32_t port, flags; };
      switch (op) {
        case 4: {  // CREATE2: struct work_interval_create_params, in/out
          if (!a[2] || a[3] < sizeof(CreateParams)) { *out = Sys::fail(d::EINVAL_); return true; }
          CreateParams p;
          memcpy(&p, gp<uint8_t>(a[2]), sizeof p);
          static std::atomic<uint32_t> next{1};
          p.id = static_cast<uint64_t>(getpid()) << 32 | next.fetch_add(1);
          p.port = (p.flags & 0x1 /*JOINABLE*/) ? ipc::kobject_port(mig::Kobj::kWorkInterval, p.flags) : 0;
          memcpy(gp<uint8_t>(a[2]), &p, sizeof p);
          *out = Sys::ok(0);
          return true;
        }
        case 9: {  // GET_FLAGS: id is the port's name
          uint64_t flags = 0;
          if (!a[2] || a[3] < sizeof(CreateParams) ||
              ipc::kobject_of(static_cast<uint32_t>(a[1]), &flags) != mig::Kobj::kWorkInterval) {
            *out = Sys::fail(d::EINVAL_);
            return true;
          }
          CreateParams p{0, static_cast<uint32_t>(a[1]), static_cast<uint32_t>(flags)};
          memcpy(gp<uint8_t>(a[2]), &p, sizeof p);
          *out = Sys::ok(0);
          return true;
        }
        case 1: *out = Sys::fail(d::ENOTSUP_); return true;  // CREATE: removed from XNU
        default:  // DESTROY, NOTIFY, JOIN, SET_NAME, SET_WORKLOAD_ID (its parameters stay as given)
          *out = Sys::ok(0);
          return true;
      }
    }
    case B_iopolicysys: {
      // (cmd, struct _iopol_param_t* {iop_scope, iop_iotype, iop_policy}):
      // IOPOL_CMD_GET 1, IOPOL_CMD_SET 2.
      // Scope: IOPOL_SCOPE_PROCESS 0, IOPOL_SCOPE_THREAD 1, IOPOL_SCOPE_DARWIN_BG 2.
      static std::atomic<int32_t> g_iopol[3][32]{};
      thread_local int32_t t_iopol[32]{};
      if (!a[1]) { *out = Sys::fail(d::EFAULT_); return true; }
      int32_t p[3];
      memcpy(p, gp<uint8_t>(a[1]), sizeof p);
      int32_t scope = p[0], type = p[1], policy = p[2];
      if (scope < 0 || scope > 2 || type < 0 || type >= 32) { *out = Sys::fail(d::EINVAL_); return true; }
      if (a[0] == 2) {
        if (scope == 1) t_iopol[type] = policy;
        else g_iopol[scope][type].store(policy, std::memory_order_relaxed);
      } else if (a[0] == 1) {
        int32_t v = scope == 1 ? t_iopol[type] : g_iopol[scope][type].load(std::memory_order_relaxed);
        memcpy(gp<uint8_t>(a[1]) + 8, &v, 4);
      } else {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_coalition: {
      // (operation, uint64_t* cid, flags): CREATE 1 returns a new id
      if (a[0] == 1 && a[1]) {
        uint64_t id = g_next_coalition.fetch_add(1);
        memcpy(gp<uint8_t>(a[1]), &id, 8);
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_coalition_info: {
      // coalition_info(uint32_t flavor, uint64_t *cid, void *buffer, size_t *bufsize) -- XNU's
      // bsd/kern/sys_coalition.c, and the shape matters: `cid` is an in pointer to the coalition
      // the caller means, and `bufsize` is an in/out pointer to the size of `buffer`, read with
      // copyin before the flavor is looked at.
      //
      // This read `a[1]` as the buffer and `a[2]` as its size, so `cid`'s address was treated as
      // an output buffer, the flavor's buffer was treated as a size, and every call answered
      // ERANGE (34) once the size slot held a small number. That is the 34 in launchd's
      // "failed to query memory status priority ... Result too large (34)", which is the job
      // assumption (0x3) that ends 155 s into every boot in the 0xf abort.
      //
      // A process here is in one jetsam coalition, id 1, and every process is in it: the
      // resource usage of it is all zeroes, which is an honest answer for an idle system.
      const uint32_t flavor = static_cast<uint32_t>(a[0]);
      const uint64_t cidp = a[1], buffer = a[2], bufsizep = a[3];
      uint64_t cid = 1;
      if (cidp) memcpy(&cid, gp<uint8_t>(cidp), sizeof cid);
      // XNU reads the size, copies out MIN(size, ...) and writes the copied length back.
      uint64_t cap = 0;
      if (bufsizep) memcpy(&cap, gp<uint8_t>(bufsizep), sizeof cap);
      // XNU's copyout is `copyout(src, buffer, MIN(bufsize, sizeof(*src)))`: a short buffer
      // gets what fits, not an error, and `bufsize` is not written back by coalition_info.
      const auto put = [&](const void* src, size_t len) {
        const size_t n = cap < len ? static_cast<size_t>(cap) : len;
        if (buffer && n) memcpy(gp<uint8_t>(buffer), src, n);
        return true;
      };
      switch (flavor) {
        case 1: {  // COALITION_INFO_RESOURCE_USAGE: struct coalition_resource_usage, all zero
          // 22 counts of 8 bytes, then COALITION_NUM_THREAD_QOS_TYPES (7) of them, then 7 more:
          // 232 bytes, the struct in osfmk/mach/coalition.h. All zero is an idle system's
          // answer, which is what this is.
          uint8_t zeros[232] = {};
          put(zeros, sizeof zeros);
          break;
        }
        case 2:   // COALITION_INFO_SET_NAME: a name, kept nowhere
          *out = Sys::ok(0);
          return true;
        case 3:   // COALITION_INFO_SET_EFFICIENCY: no e-cores to steer by
          *out = Sys::ok(0);
          return true;
        default:
          // A flavor nobody here implements: XNU's own default is EINVAL, and a caller that
          // gets EINVAL learns the kernel does not have that query rather than that something
          // broke.
          *out = Sys::fail(d::EINVAL_);
          return true;
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_persona:
      *out = persona_call(a);
      return true;
    case B_fileport_makeport:
      *out = fileport_makeport(static_cast<int>(a[0]), a[1]);
      return true;
    case B_fileport_makefd:
      *out = fileport_makefd(static_cast<uint32_t>(a[0]));
      return true;
    case B_csrctl:
      *out = Sys::fail(d::EPERM_);    // all protections on
      return true;
    case B_audit_session_self:
      *out = Sys::ok(0);              // MACH_PORT_NULL: no audit sessions
      return true;
    case B_getaudit_addr:
      if (a[0] && a[1]) memset(gp<uint8_t>(a[0]), 0, a[1]);
      *out = Sys::ok();
      return true;
    case B_kas_info:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_stack_snapshot_with_config:
    case B_microstackshot:
    case B_grab_pgo_data:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_thread_selfusage:
      *out = Sys::ok(0);
      return true;
    case B_thread_selfcounts:
      if (a[1] && a[2]) memset(gp<uint8_t>(a[1]), 0, a[2]);
      *out = Sys::ok();
      return true;
    case B_os_fault_with_payload:
      logf("ikernel: os_fault_with_payload ns %llu code %#llx: %s", (unsigned long long)a[0],
           (unsigned long long)a[1], a[4] ? reinterpret_cast<const char*>(a[4]) : "");
      *out = Sys::ok();
      return true;
    case B_gethostuuid: {
      // (uuid_t, timespec*): the platform UUID (IOPlatformUUID)
      static const uint8_t kUuid[16] = {0x6B, 0x0E, 0x3C, 0x9A, 0x1D, 0x27, 0x4F, 0x2A,
                                        0x9C, 0x11, 0xD2, 0x7A, 0x00, 0x00, 0x00, 0x01};
      memcpy(gp<uint8_t>(a[0]), kUuid, 16);
      *out = Sys::ok();
      return true;
    }
    case B_getrusage:
      if (a[1]) memset(gp<uint8_t>(a[1]), 0, 144);
      *out = Sys::ok();
      return true;
    case B_setrlimit:
      *out = Sys::ok();
      return true;
    case B_sigpending:
      if (a[0]) memset(gp<uint8_t>(a[0]), 0, 4);
      *out = Sys::ok();
      return true;
    case B_task_read_for_pid:
    case B_task_inspect_for_pid:
      *out = Sys::fail(d::EPERM_);
      return true;
    default:
      return false;
  }
}

}  // namespace idroid::trap
