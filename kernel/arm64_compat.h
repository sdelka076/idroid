#pragma once

#include <cmath>
#include <cstdint>

namespace idroid::arm64_compat {

// FJCVTZS Wd, Dn (FEAT_JSCVT): JavaScript's ToInt32 conversion. It truncates toward
// zero and returns the low 32 bits, rather than saturating to the signed 32-bit range.
inline constexpr uint32_t kFjcvtzsMask = 0xFFFFFC00u;
inline constexpr uint32_t kFjcvtzsOpcode = 0x1E7E0000u;

struct FjcvtzsResult {
  uint32_t value;
  bool inexact;       // The instruction's Z-flag result (not the architectural NZCV Z bit).
  bool invalid;       // NaN or infinity.
  bool fpsrInexact;   // Fractional input raises FPSR.IXC; negative zero alone does not.
};

inline bool decode_fjcvtzs(uint32_t instruction, unsigned* rd, unsigned* rn) {
  if ((instruction & kFjcvtzsMask) != kFjcvtzsOpcode) return false;
  if (rd) *rd = instruction & 31;
  if (rn) *rn = (instruction >> 5) & 31;
  return true;
}

inline FjcvtzsResult fjcvtzs(double value) {
  if (!std::isfinite(value)) return {0, true, true, false};

  // Conversion of -0.0 is called inexact by the architecture's JS-specific operation.
  const bool negativeZero = value == 0.0 && std::signbit(value);
  const double truncated = std::trunc(value);
  const bool fractional = truncated != value;

  // Convert modulo 2^32 without an out-of-range C++ float-to-integer conversion.
  constexpr double kModulus = 4294967296.0;
  double modulo = std::fmod(truncated, kModulus);
  if (modulo < 0.0) modulo += kModulus;
  return {static_cast<uint32_t>(modulo), fractional || negativeZero, false, fractional};
}

}  // namespace idroid::arm64_compat
