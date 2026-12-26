  _now@153319124() {  // 0x1a2864, 124 bytes
    var t1;
    if (OverlayPortalController._wallTime@153319124 == THR.field_0x90) {
      var t0 = InitLateStaticField(OverlayPortalController._wallTime@153319124);
      t1 = t0;
    } else {
      t1 = OverlayPortalController._wallTime@153319124;
    }
    var t2 = t1.toSigned(32) >> 1;
    if (t1 & 1 != 0) {
      t2 = t1.field_0x8;
    }
    OverlayPortalController._wallTime@153319124 = t2 + 1;
    return t2 + 1;
  }
