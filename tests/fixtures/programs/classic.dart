// Dart 2.19 language level on purpose: every release from 2.19 on compiles it.
// @dart = 2.19
import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

abstract class Shape { double area(); String get label => 'shape'; }
class Circle extends Shape { final double r; Circle(this.r);
  @override double area() => 3.14159 * r * r; @override String get label => 'circle'; }
class Box extends Shape { final double w, h; Box(this.w, this.h);
  @override double area() => w * h; }
mixin Named { String name = 'anon'; String hello() => 'hello $name'; }
class Person with Named { int age; Person(this.age); }
enum Tone { low, mid, high }
class Cell<T> { T value; Cell(this.value); R map<R>(R Function(T) f) => f(value); }
class Ledger { final String id; int _cents = 0; final List<String> _log = [];
  static int opened = 0; static const int limit = 1000000;
  Ledger(this.id) { opened++; }
  factory Ledger.named(String n) => Ledger('acc-$n');
  void deposit(int c) { if (c <= 0 || _cents + c > limit) throw ArgumentError.value(c,
    'c');
    _cents += c; _log.add('dep:$c'); }
  int get cents => _cents; Iterable<String> get log sync* { yield* _log; } }
Future<int> later(int v) async { await Future.delayed(const Duration(milliseconds: 1));
    return v + 1; }
Stream<int> counter(int n) async* { for (var i = 0; i < n; i++) { yield i; } }
int fib(int n) => n < 2 ? n : fib(n - 1) + fib(n - 2);

void main(List<String> args) async {
  final shapes = <Shape>[Circle(1.5 + args.length), Box(2, 3)];
  var total = 0.0;
  for (final s in shapes) { total += s.area(); print('${s.label} ${s.area()}'); }
  final p = Person(41)..name = 'Dana';
  print(p.hello());
  print(Cell<int>(7).map((v) => v * args.length + 3));
  final m = <String, Object>{'a': 1, 'b': 2.5,
    for (final c in Tone.values) c.name: c.index};
  print(jsonEncode(m));
  final bytes = Uint8List.fromList(utf8.encode('snapshot test data'));
  var sum = 0x7fffffffffff;
  for (final x in bytes) { sum = (sum * 31 + x) & 0xffffffffffff; }
  print(sum.toRadixString(16));
  print(await later(total.toInt()));
  await for (final v in counter(3)) { print(v); }
  final acc = Ledger.named('x')..deposit(250)..deposit(1);
  try { acc.deposit(-1); } on ArgumentError catch (e) { print(e.name); }
  print('${acc.cents} ${acc.log.join(",")} ${Ledger.opened}');
  final q = Queue<int>()..addAll(List.generate(5, (i) => fib(i + 10)));
  while (q.isNotEmpty) { print(q.removeFirst()); }
  switch (Tone.values[args.length % 3]) { case Tone.low: print('L'); break;
    default: print('other'); }
  print(const ['yes', 'si', 3, 4.5, true, null, {'k': [1, 2]}]);
}
