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

  return ok ? 0 : 1;
}
