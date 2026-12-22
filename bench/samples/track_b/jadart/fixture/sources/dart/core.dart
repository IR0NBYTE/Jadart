  length(...) {  // 0x295dcc, 172 bytes
    var t0 = FP.field_0x10;
    var t1 = t0.iterator;
    var t2 = t1;
    var t3 = 0;
    while (true) {
      if ((t2.sel_m0x1000(...) >> 4) & 1 != 0) break;
      t2 = t1;
      t3 += 1;
    }
    return t3;
  }
  single() {  // 0x165ea8, 128 bytes
    if ((this.field_0xc.toSigned(32) >> 1) == 1) {
      if (0 u< (this.field_0xc.toSigned(32) >> 1)) {
        return this.field_0x10.field_0x10;
      } else {
        throw RangeError();
      }
    } else {
      if ((this.field_0xc.toSigned(32) >> 1) == 0) {
        throw noElement();
      } else {
        throw tooMany();
      }
    }
    L_0x2f48c:
    L_0x2f498:
  }
