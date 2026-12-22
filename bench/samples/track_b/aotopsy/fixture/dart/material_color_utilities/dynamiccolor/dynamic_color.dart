  dynamic getArgb_4b57c() {
    block_1:;
    final t1 = DynamicColor.getHct();
    if (t1.f19 == THR.f144) {
      final t2 = LateInitializationErrorStubWithoutFpuRegs(t1.f19);
    } else if ((t1.f19 & 1) == 0) {
      block_4:;
      return t1;
    } else {
      goto block_4;
    }
    // --- code omitted by the structured walk, shown verbatim ---
    // orphan block 5 @ 0x182040
    final t3 = StackOverflowStubWithoutFpuRegs(t1.f19);
    goto block_1;
  }
