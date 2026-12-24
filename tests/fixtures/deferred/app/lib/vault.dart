class Vault {
  final String owner;
  int balance;
  Vault(this.owner, this.balance);
  int withdrawDeferred(int n) {
    if (n > balance) throw StateError('deferred: short by ${n - balance}');
    balance -= n;
    return balance;
  }
  String describeDeferred() => 'vault of $owner holds $balance';
}

int deferredTwice(int x) => x * 2 + 1;
List<String> deferredNames() => ['alpha-deferred', 'beta-deferred'];
