// What rt_lib.h declares and nothing defines yet: each gives its function up.
// Written by a script while the runtime grows; a name leaves this file when
// it is written for real.
#include "rt_int.h"

namespace rt {

Val b_bytearray(Val x) { refuse("b_bytearray is not in the engine yet"); }
Val it_count(Val a, Val b) { refuse("it_count is not in the engine yet"); }
Val it_accumulate(Val it) { refuse("it_accumulate is not in the engine yet"); }
Val it_product(Val a, Val b) { refuse("it_product is not in the engine yet"); }
Val it_zip_longest(Val a, Val b, Val fill) {
    refuse("it_zip_longest is not in the engine yet");
}
Val it_takewhile(Val f, Val it) { refuse("it_takewhile is not in the engine yet"); }
Val it_groupby(Val it, Val key) { refuse("it_groupby is not in the engine yet"); }
Val memo_get2(Val m, Val a, Val b) { refuse("memo_get2 is not in the engine yet"); }
void memo_put2(Val m, Val a, Val b, Val v) {
    refuse("memo_put2 is not in the engine yet");
}
Val memo_get3(Val m, Val a, Val b, Val c) {
    refuse("memo_get3 is not in the engine yet");
}
void memo_put3(Val m, Val a, Val b, Val c, Val v) {
    refuse("memo_put3 is not in the engine yet");
}
Val m__replace(Val self) { refuse("m__replace is not in the engine yet"); }
Val m__asdict(Val self) { refuse("m__asdict is not in the engine yet"); }
void evacuate() {}

}  // namespace rt
