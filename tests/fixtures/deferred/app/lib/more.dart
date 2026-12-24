String moreGreeting(String who) => 'second unit greets $who';
class Ledger {
  final List<int> rows = [];
  void addRow(int v) => rows.add(v);
  int total() => rows.fold(0, (a, b) => a + b);
}
