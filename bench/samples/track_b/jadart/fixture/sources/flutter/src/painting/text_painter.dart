  ellipsis(a1) {  // 0x16bccc, 164 bytes
    if (this.field_0x20.==(a1)) {
      return NULL;
    } else {
      this.field_0x20 = a1;
      markNeedsLayout(this);
      return NULL;
    }
  }
