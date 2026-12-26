  build() {  // 0x240208, 208 bytes
    var t0 = new List();
    t0.field_0x10 = const Type{"_AnyTapGestureRecognizer@191005443"};
    var t1 = this.field_0x10;
    var t2 = new _AnyTapGestureRecognizerFactory@191005443();
    t2.field_0xc = t1;
    t0.field_0x14 = t2;
    var t3 = Map._fromLiteral@0150898(const TypeArguments{"Type, GestureRecognizerFactory<GestureRecognizer>"}, t0);
    var t4 = this.field_0xc;
    var t5 = new RawGestureDetector();
    t5.field_0xc = t4;
    t5.field_0x10 = t3;
    t5.field_0x14 = HitTestBehavior.opaque;
    t5.field_0x18 = false;
    return t5;
  }
