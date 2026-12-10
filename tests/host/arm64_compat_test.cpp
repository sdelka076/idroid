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

  return ok ? 0 : 1;
}
