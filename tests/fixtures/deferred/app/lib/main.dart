import 'vault.dart' deferred as vault;
import 'more.dart' deferred as more;

class RootAccount {
  String name;
  RootAccount(this.name);
  String rootDescribe() => 'root account $name';
}

Future<void> main(List<String> args) async {
  final a = RootAccount(args.isEmpty ? 'nobody' : args.first);
  print(a.rootDescribe());
  await vault.loadLibrary();
  final v = vault.Vault(a.name, 100);
  print(v.withdrawDeferred(args.length + 30));
  print(v.describeDeferred());
  print(vault.deferredTwice(args.length));
  print(vault.deferredNames());
  await more.loadLibrary();
  print(more.moreGreeting(a.name));
  final l = more.Ledger()..addRow(3)..addRow(args.length);
  print(l.total());
}
