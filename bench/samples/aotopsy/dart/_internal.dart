  dynamic hash20_f23dc() {
      if (x25 == 0) {
        block_45:;
        return x0;
      } else if (x0 == 0) {
        while (argsDesc == 0) {
          if (argsDesc == 0) {
            block_10:;
            while ((x25 & 3) == 0) {
              if ((x25 & 3) == 0) {
                block_17:;
                while (argsDesc == 0) {
                  if (arg3 + arg1 == 0) {
                    block_46:;
                    return arg0;
                  } else if (arg3 + arg1 != 0) {
                    if (arg3 + arg1 + (arg3 + arg1) != 0) {
                      block_25:;
                      if ((arg3 & 3) == 0) {
                        if (x0 == 0) {
                          block_31:;
                          while ((x20.f23 & 3) == 0) {
                            if ((x20.f23 & 3) == 0) {
                              while ((arg3 & 3 & 3) == 0) {
                                if ((arg3 & 3 & 3) == 0) {
                                  block_39:;
                                  if (x20.f23 == 0) {
                                    block_41:;
                                    if ((arg0 >> 5 & 1) == 0) {
                                      // inlined _block_44
                                        block_44:;
                                        goto block_45;
                                    } else {
                                      return _block_42();
                                    }
                                  } else {
                                    return arg3 + arg1 + (arg3 + arg1) + 2;
                                  }
                                } else if (((arg3 & 3) >> 5 & 1) == 0) {
                                  goto block_46;
                                } else if ((arg3 & 3) != 0) {
                                  goto block_39;
                                } else {
                                  return _block_38();
                                }
                              }
                            } else {
                              continue;
                            }
                          }
                        } else if (arg3 + arg1 + (arg3 + arg1) >= arg0) {
                          goto block_31;
                        } else {
                          goto block_31;
                        }
                      } else {
                        continue;
                      }
                    } else if ((arg3 & 3) == 0) {
                      goto block_31;
                    } else {
                      goto block_25;
                    }
                  } else {
                    return x19;
                  }
                }
              } else if (argsDesc + 8 != x0) {
                if ((x25 & 3) - 1 != 0) {
                  continue;
                } else {
                  goto block_17;
                }
              } else {
                goto block_31;
              }
            }
          } else if ((arg0 & 3) == 0) {
            goto block_10;
          } else {
            continue;
          }
        }
      } else {
        x20.f7 = x25;
        if (CODE != 0) {
          block_5:;
          x20.f31 = argsDesc;
          goto block_41;
        } else if (x25 != 0) {
          goto block_5;
        } else if (x25 == 0) {
          goto block_46;
        } else {
          goto block_5;
        }
      }
      // --- code omitted by the structured walk, shown verbatim ---
      // orphan block 43 @ 0x228f98
      if (x25 != 0) {
        goto block_46;
      } else {
        block_44:;
        goto block_45;
      }
      // orphan block 47 @ 0x228fb0
    }
