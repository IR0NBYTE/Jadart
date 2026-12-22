  getArgb() {  // 0x181ffc, 84 bytes
    var t0 = getHct(this, x2);
    if (t0.field_0x14 != THR.field_0x90) {
      var t1;
      if (t0.field_0x14 & 1 != 0) {
        t1 = t0.field_0x14.field_0x8;
      } else {
        t1 = t0.field_0x14.toSigned(32) >> 1;
      }
      return t1;
    } else {
      throw LateInitializationError();
    }
  }
