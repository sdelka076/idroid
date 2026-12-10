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

enum class PAuthKind : uint8_t {
  kNone,
  kNoop,        // PAC*/AUT*/XPAC*: identity with the keys off
  kBranch,      // BRAA*/RETAA: a plain branch
  kBranchLink,  // BLRAA*
  kPacga,       // the one PAC with a software fallback
  kHint,        // a HINT: PACIA1716/AUTIA1716 and the like, NOP with the keys off
};

struct PAuthInstruction {
  PAuthKind kind = PAuthKind::kNone;
  unsigned rd = 0;
  unsigned rn = 0;
  unsigned rm = 0;
};

// When address-authentication keys are disabled (the mode ikernel requests), PAC/AUT and
// XPAC instructions are identity operations. Authenticated branches are plain branches.
// PACGA is handled separately with a per-process software key when the host lacks FEAT_PACG.
//
// Every form FEAT_PAuth defines is here, because one that is missing is a SIGILL in the
// middle of an install on a phone whose CPU has no pointer authentication of its own: the
// report of such a crash names the PC and the registers but not which instruction it was.
inline bool decode_pauth(uint32_t instruction, PAuthInstruction* decoded) {
  // The sixteen data-processing forms: opcode 0xDAC1_0000 plus a 4-bit index in bits 13:10,
  // with Rm in 20:16, Rn in 9:5 and Rd in 4:0.
  //
  //   index 0-7   PACIA PACIB PACDA PACDB AUTIA AUTIB AUTDA AUTDB   (with a modifier)
  //   index 8-15  PACIZA PACIZB PACDZA PACDZB AUTIZA AUTIZB AUTDZA AUTDZB (Rn = 31: the
  //               zero-modifier forms, which the linker and dyld use on data with no key)
  //
  // The Z forms were missing: an install died on "illegal instruction" at insn dac123f0
  // (PACIZA x16) at /usr/lib/dyld+0xaaa8, called from Swift's runtime inside newfs_apfs.
  // With the address keys off (thread_prepare) every one of these is a no-op.
  const uint32_t dataOp = instruction & 0xFFFFFC00u;
  if (dataOp >= 0xDAC10000u && dataOp <= 0xDAC13C00u &&
      ((dataOp - 0xDAC10000u) & 0x3FFu) == 0) {
    if (decoded) decoded->kind = PAuthKind::kNoop;
    return true;
  }
  if ((instruction & 0xFFFFFFE0u) == 0xDAC143E0u ||
      (instruction & 0xFFFFFFE0u) == 0xDAC147E0u) {
    if (decoded) decoded->kind = PAuthKind::kNoop;  // XPACI/XPACD
    return true;
  }

  const uint32_t branch = instruction & 0xFFFFFC00u;
  if (branch == 0xD71F0800u || branch == 0xD71F0C00u ||
      branch == 0xD73F0800u || branch == 0xD73F0C00u) {
    if (decoded) {
      decoded->kind = (branch & 0x00200000u) ? PAuthKind::kBranchLink : PAuthKind::kBranch;
      decoded->rn = (instruction >> 5) & 31;
      decoded->rm = instruction & 31;
    }
    return true;  // BRAA/BRAB, BLRAA/BLRAB
  }
  const uint32_t branchZero = instruction & 0xFFFFFC1Fu;
  if (branchZero == 0xD61F081Fu || branchZero == 0xD61F0C1Fu ||
      branchZero == 0xD63F081Fu || branchZero == 0xD63F0C1Fu) {
    if (decoded) {
      decoded->kind = (branchZero & 0x00200000u) ? PAuthKind::kBranchLink : PAuthKind::kBranch;
      decoded->rn = (instruction >> 5) & 31;
      decoded->rm = 31;  // zero modifier
    }
    return true;  // BRAAZ/BRABZ, BLRAAZ/BLRABZ
  }
  if (instruction == 0xD65F0BFFu || instruction == 0xD65F0FFFu) {
    if (decoded) {
      decoded->kind = PAuthKind::kBranch;
      decoded->rn = 30;  // RETAA/RETAB
    }
    return true;
  }

  if ((instruction & 0xFFE0FC00u) == 0x9AC03000u) {
    if (decoded) {
      decoded->kind = PAuthKind::kPacga;
      decoded->rd = instruction & 31;
      decoded->rn = (instruction >> 5) & 31;
      decoded->rm = (instruction >> 16) & 31;
    }
    return true;
  }

  // HINT space. FEAT_PAuth gives some of these a meaning — PACIA1716, PACIB1716,
  // AUTIA1716, AUTIB1716, PACIAZ, PACIBZ, AUTIAZ, AUTIBZ, and the SVE aliases — and with the
  // keys off each is a no-op. The space is architecturally all no-ops (HINT #n with an
  // unknown n does nothing), so the whole of it can be stepped over, which is what the
  // linker's PLT stubs and libc's setjmp/longjmp need when the guest rides a HINT.
  if ((instruction & 0xFFFFF01Fu) == 0xD503201Fu) {
    if (decoded) decoded->kind = PAuthKind::kHint;
    return true;
  }
  return false;
}

inline uint64_t pacga_fallback(uint64_t data, uint64_t modifier, uint64_t key0, uint64_t key1) {
  // PACGA returns a 32-bit code in bits 63:32. This SipHash-based fallback is not an
  // architectural PAC and must not be treated as a security boundary; it provides a
  // stable per-process opaque value when the host has no generic authentication key.
  auto rotl = [](uint64_t x, int b) { return (x << b) | (x >> (64 - b)); };
  uint64_t v0 = 0x736f6d6570736575ull ^ key0;
  uint64_t v1 = 0x646f72616e646f6dull ^ key1;
  uint64_t v2 = 0x6c7967656e657261ull ^ key0;
  uint64_t v3 = 0x7465646279746573ull ^ key1;
  auto round = [&] {
    v0 += v1; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32);
    v2 += v3; v3 = rotl(v3, 16); v3 ^= v2;
    v0 += v3; v3 = rotl(v3, 21); v3 ^= v0;
    v2 += v1; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32);
  };
  v3 ^= data; round(); round(); v0 ^= data;
  v3 ^= modifier; round(); round(); v0 ^= modifier;
  constexpr uint64_t finalBlock = 16ull << 56;
  v3 ^= finalBlock; round(); round(); v0 ^= finalBlock;
  v2 ^= 0xFF;
  round(); round(); round(); round();
  return (v0 ^ v1 ^ v2 ^ v3) & 0xFFFFFFFF00000000ull;
}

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
