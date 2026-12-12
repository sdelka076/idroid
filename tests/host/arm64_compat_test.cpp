#include "arm64_compat.h"

#include <cmath>
#include <cstdio>
#include <limits>

namespace {

bool expect(bool condition, const char* message) {
  if (!condition) std::fprintf(stderr, "FAIL: %s\n", message);
  return condition;
}

}  // namespace

int main() {
  using idroid::arm64_compat::decode_fjcvtzs;
  using idroid::arm64_compat::fjcvtzs;
  bool ok = true;

  // FJCVTZS W3, D7: fixed opcode plus Rn in bits 9:5 and Rd in bits 4:0.
  unsigned rd = 99, rn = 99;
  ok &= expect(decode_fjcvtzs(0x1E7E00E3u, &rd, &rn) && rd == 3 && rn == 7,
               "decode FJCVTZS registers");
  ok &= expect(!decode_fjcvtzs(0x1E7F00E3u, &rd, &rn), "reject a different FP conversion");

  auto r = fjcvtzs(1.75);
  ok &= expect(r.value == 1 && r.inexact && !r.invalid, "truncate positive fractional input");
  r = fjcvtzs(-1.75);
  ok &= expect(r.value == 0xFFFFFFFFu && r.inexact && !r.invalid,
               "truncate negative fractional input modulo 2^32");
  r = fjcvtzs(4294967297.0);
  ok &= expect(r.value == 1 && !r.inexact && !r.invalid, "wrap an integral value modulo 2^32");
  r = fjcvtzs(-4294967297.0);
  ok &= expect(r.value == 0xFFFFFFFFu && !r.inexact && !r.invalid,
               "wrap a negative integral value modulo 2^32");
  r = fjcvtzs(-0.0);
  ok &= expect(r.value == 0 && r.inexact && !r.invalid, "mark negative zero inexact");
  r = fjcvtzs(std::numeric_limits<double>::quiet_NaN());
  ok &= expect(r.value == 0 && r.inexact && r.invalid, "convert NaN to zero");
  r = fjcvtzs(std::numeric_limits<double>::infinity());
  ok &= expect(r.value == 0 && r.inexact && r.invalid, "convert infinity to zero");

  using idroid::arm64_compat::PAuthInstruction;
  using idroid::arm64_compat::PAuthKind;
  using idroid::arm64_compat::decode_pauth;
  PAuthInstruction pauth{};
  ok &= expect(decode_pauth(0xDAC10020u, &pauth) && pauth.kind == PAuthKind::kNoop,
               "decode PACIA as a key-disabled no-op");
  ok &= expect(decode_pauth(0xDAC143E5u, &pauth) && pauth.kind == PAuthKind::kNoop,
               "decode XPACI with a nonzero destination");
  ok &= expect(decode_pauth(0xD71F0886u, &pauth) && pauth.kind == PAuthKind::kBranch &&
                   pauth.rn == 4 && pauth.rm == 6,
               "decode BRAA registers");
  ok &= expect(decode_pauth(0xD71F0C86u, &pauth) && pauth.kind == PAuthKind::kBranch &&
                   pauth.rn == 4 && pauth.rm == 6,
               "decode BRAB registers");
  ok &= expect(decode_pauth(0xD73F0886u, &pauth) && pauth.kind == PAuthKind::kBranchLink &&
                   pauth.rn == 4 && pauth.rm == 6,
               "decode BLRAA registers");
  ok &= expect(decode_pauth(0xD63F093Fu, &pauth) && pauth.kind == PAuthKind::kBranchLink &&
                   pauth.rn == 9,
               "decode BLRAAZ register");
  ok &= expect(decode_pauth(0xD65F0BFFu, &pauth) && pauth.kind == PAuthKind::kBranch &&
                   pauth.rn == 30,
               "decode RETAA");
  const uint32_t pacgaInstruction = 0x9AC03000u | (4u << 16) | (3u << 5) | 2u;
  ok &= expect(decode_pauth(pacgaInstruction, &pauth) && pauth.kind == PAuthKind::kPacga &&
                   pauth.rd == 2 && pauth.rn == 3 && pauth.rm == 4,
               "decode PACGA registers");
  const uint64_t pacga = idroid::arm64_compat::pacga_fallback(1, 2, 3, 4);
  ok &= expect((pacga & 0xFFFFFFFFull) == 0 && pacga == idroid::arm64_compat::pacga_fallback(1, 2, 3, 4) &&
                   pacga != idroid::arm64_compat::pacga_fallback(1, 3, 3, 4),
               "PACGA fallback is stable and keyed");

  // The data-processing forms, all sixteen: indices 0-7 with a modifier, 8-15 with Rn = 31
  // (the Z forms). The Z half was missing, and this exact instruction stopped an install:
  // "insn dac123f0 at /usr/lib/dyld+0xaaa8", a PACIZA x16 in dyld called from Swift's
  // runtime inside newfs_apfs on a phone whose CPU has no pointer authentication.
  ok &= expect(decode_pauth(0xDAC123F0u, &pauth) && pauth.kind == PAuthKind::kNoop,
               "decode PACIZA x16, the instruction that crashed newfs_apfs");
  {
    const char* names[16] = {"PACIA", "PACIB", "PACDA", "PACDB", "AUTIA", "AUTIB", "AUTDA", "AUTDB",
                             "PACIZA", "PACIZB", "PACDZA", "PACDZB", "AUTIZA", "AUTIZB", "AUTDZA", "AUTDZB"};
    for (uint32_t index = 0; index < 16; ++index) {
      // The index is bits 13:10, Rn is 9:5 (31 for the Z forms), Rd is 4:0. Bits 20:16 are
      // part of the 0xDAC1 opcode here, which is why the real instruction below
      // (dac123f0: index 8, Rn 31, Rd 16) is the shape Apple's tools emit.
      const uint32_t rn = index < 8 ? 3u : 31u;
      const uint32_t insn = 0xDAC10000u | (index << 10) | (rn << 5) | 16u;
      char message[64];
      std::snprintf(message, sizeof message, "decode %s", names[index]);
      ok &= expect(decode_pauth(insn, &pauth) && pauth.kind == PAuthKind::kNoop, message);
    }
  }
  // Nothing above index 15 is a data-processing PAC (0xDAC1_4000 is not one).
  ok &= expect(!decode_pauth(0xDAC14000u, &pauth), "reject a non-PAC word in the 0xDAC1 space");

  // The HINT-space forms: with the address keys off they do nothing, and before this was
  // handled they were the SIGILL that stopped an install in newfs_apfs (whose crash report
  // names the PC but not the instruction's meaning).
  ok &= expect(decode_pauth(0xD503211Fu, &pauth) && pauth.kind == PAuthKind::kHint,
               "decode PACIA1716");
  ok &= expect(decode_pauth(0xD503215Fu, &pauth) && pauth.kind == PAuthKind::kHint,
               "decode AUTIA1716");
  ok &= expect(decode_pauth(0xD503213Fu, &pauth) && pauth.kind == PAuthKind::kHint,
               "decode PACIAZ");
  ok &= expect(decode_pauth(0xD503233Fu, &pauth) && pauth.kind == PAuthKind::kHint,
               "decode PACIBZ");
  // NOP itself (HINT #0) is in the same space and must stay a NOP, not become a branch.
  ok &= expect(decode_pauth(0xD503201Fu, &pauth) && pauth.kind == PAuthKind::kHint,
               "decode NOP as a hint");
  // HINT #20 is /etc/hint, still a HINT: no register, no branch.
  ok &= expect(decode_pauth(0xD5032A1Fu, &pauth) && pauth.kind == PAuthKind::kHint,
               "decode HINT #20");
  // Outside the HINT space nothing is claimed, so the SIGILL path still reports it.
  // ISB (0xD5033FDF) has op1 = 3: a barrier, not a HINT, and not for this decoder.
  ok &= expect(!decode_pauth(0xD5033FDFu, &pauth), "reject ISB (a barrier, not a HINT)");
  // A load/compare must never be taken for a hint (the mask requires bits 31:12 and 4:0).
  // LDRA. The first word is real code: 0xF8205D2A is the instruction powerd,
  // containermanagerd, UserEventAgent and bluetoothd took SIGILL on at 10:56.
  ok &= expect(decode_pauth(0xF8205D2Au, &pauth) && pauth.kind == PAuthKind::kLdra &&
                   pauth.rd == 10 && pauth.rn == 9 && pauth.offset == 40 && pauth.writeback == 1 &&
                   !pauth.sign_data,
               "ldraa x10, [x9, #0x28]!: writes the base back, +40, key A");
  ok &= expect(decode_pauth(0xF87FCF8Eu, &pauth) && pauth.kind == PAuthKind::kLdra &&
                   pauth.rd == 14 && pauth.rn == 28 && pauth.offset == -32 && pauth.writeback == 1,
               "ldraa x14, [x28, #-0x20]!: a negative offset");
  ok &= expect(decode_pauth(0xF8E96431u, &pauth) && pauth.kind == PAuthKind::kLdra &&
                   pauth.rd == 17 && pauth.rn == 1 && pauth.offset == -2896 && pauth.writeback == 0 &&
                   pauth.sign_data,
               "ldrab x17, [x1, #-0xb50]: key B, no writeback");
  ok &= expect(decode_pauth(0xF83815F5u, &pauth) && pauth.kind == PAuthKind::kLdra &&
                   pauth.offset == 3080 && pauth.writeback == 0,
               "ldraa x21, [x15, #0xc08]: bit 9 of the immediate is part of the offset");
  ok &= expect(!decode_pauth(0xF820012Au, &pauth), "reject LDADD from the same space (bit 10 clear)");
  ok &= expect(!decode_pauth(0xF9000000u, &pauth), "reject STR (bit 21 clear)");

  ok &= expect(!decode_pauth(0xF9400000u, &pauth), "reject LDR (a load)");
  ok &= expect(!decode_pauth(0xD65F03C0u, &pauth), "reject RET (not a PAC form)");

  return ok ? 0 : 1;
}
