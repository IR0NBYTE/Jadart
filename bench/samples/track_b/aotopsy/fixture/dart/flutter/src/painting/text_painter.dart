  dynamic set_ellipsis_3524c() {
    local_m8 = arg0;
    local_m16 = arg1;
    block_1:;
    stack_sp = arg1;
    stack_p8 = arg0.ellipsis_3524c;
    final t1 = dispatchCall([arg1, arg0, classId(arg0.ellipsis_3524c)]);
    if ((t1 >> 4 & 1) != 0) {
      local_m8.ellipsis_3524c = local_m16;
      block_5:;
      final t2 = TextPainter.markNeedsLayout(local_m8, arg0, classId(arg0.ellipsis_3524c));
      return null;
    } else {
      return null;
    }
    // --- code omitted by the structured walk, shown verbatim ---
    // orphan block 4 @ 0x16bd50
    final t3 = sub_2d3bd0(arg1, arg0, classId(arg0.ellipsis_3524c));
    goto block_5;
    // orphan block 6 @ 0x16bd68
    final t4 = StackOverflowStubWithoutFpuRegs(arg1, arg0, classId(arg0.ellipsis_3524c));
    goto block_1;
  }
