// AttributedString_op_add_2
// raw disassembly:
//  0x190a64: mov CODE_REG, CODE_REG
//  0x190a68: mov x6, x5
//
dynamic AttributedString_op_add_2() {
  dynamic CODE_REG;
  dynamic x0;
  dynamic x25;
  dynamic x6;
  x6 = x5; // 0x190a68
  memSet(x20, 0x17, CODE_REG); // 0x190a6c
  memSet(x20, 0x27, x0); // 0x190a70
  x25 = CODE_REG & 3; // 0x190a74
  while (true) {
    if (x6 != x6) {
    } else {
      if (x6 == 0) {
      } else {
        CODE_REG = CODE_REG & 3; // 0x190a94
        while (true) {
          x0 = CODE_REG; // 0x190ab8
          return x0;
        }
        x0 = x6; // 0x190acc
        return x0;
      }
    }
  }
}
