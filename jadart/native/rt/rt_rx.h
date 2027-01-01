// The matchers written for fixed patterns (jadart/native/regexgen.py): what the
// runtime and the generated file `rt_re_gen.inc` agree on.
//
// A matcher answers for its one pattern what the interpreter of rt_re.cpp answers.
// From `at` in the text s[0..end) it finds the match sre finds, fills
// caps[0 .. 2 * (ngroups + 1)) with the spans of the match and of the groups (-1 for
// a group that took no part) and *lastindex (-1 for none), and returns 1; or it
// returns 0, and caps holds nothing of use. `mode` is a sum of
//     1   a search: try each place from `at` on (else only `at`)
//     2   the match must end at `end` (fullmatch)
//     4   an empty match at `at` does not count (the step after an empty match in
//         findall, finditer, sub and split)
// The text starts at s[0] (what `^` and `\b` look at) and 0 <= at <= end. sre has
// ways of its own when pos is past endpos: such a call is not for a matcher.
#ifndef RT_RX_H
#define RT_RX_H
#include "rt.h"
#include <string.h>

namespace rt {

#ifndef RX_GEN_TYPES
#define RX_GEN_TYPES
typedef int (*RxFn8)(const uint8_t* s, int64_t end, int64_t at, int mode, int64_t* caps,
                     int64_t* lastindex);
typedef int (*RxFn32)(const uint32_t* s, int64_t end, int64_t at, int mode, int64_t* caps,
                      int64_t* lastindex);
struct RxGen {
    const uint8_t* pat8; const uint32_t* pat32;     // the pattern's characters: one of
    uint32_t len; bool is_bytes;                    // the two
    int64_t flags;                                  // Pattern.flags
    uint32_t ngroups;
    RxFn8 on8; RxFn32 on32;
};
#endif

// What a matcher asks of the runtime: the class of a character above 255 (below, it
// has tables of its own), and whether the stack has room for one more round of a
// repeated group. Both give the call up as the interpreter does.
bool re_is_word(uint32_t c);
bool re_is_digit(uint32_t c);
bool re_is_space(uint32_t c);
#define RX_HI_WORD(c) rt::re_is_word(c)
#define RX_HI_DIGIT(c) rt::re_is_digit(c)
#define RX_HI_SPACE(c) rt::re_is_space(c)
#define RX_DEEP() do { \
        if (RT_UNLIKELY((char*)__builtin_frame_address(0) < rt::T.stack_limit)) \
            rt::stack_overflow(); \
    } while (0)

// The matchers a program brings. A pattern compiled after this call that is one of
// them, character for character, of the same kind and flags, is matched by its own.
void re_matchers(const RxGen* table, uint32_t n);

}  // namespace rt
#endif
