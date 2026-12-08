import 'dart:convert';
import 'dart:io';

import 'package:campusshield_app/api.dart';
import 'package:campusshield_app/app_state.dart';
import 'package:campusshield_app/screens/qr_scanner_screen.dart';
import 'package:campusshield_app/screens/shell.dart';
import 'package:campusshield_app/services/link_inspector_service.dart';
import 'package:campusshield_app/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';

Map<String, dynamic> fixture(String name) =>
    jsonDecode(File('test/fixtures/$name').readAsStringSync()) as Map<String, dynamic>;

/// A fake server check: returns a recorded reply, or acts unreachable when [name] is null.
LinkInspectorService serviceReturning(String? name) => LinkInspectorService(
      check: (_) async {
        if (name == null) throw const ApiException('down', 0);
        return fixture(name);
      },
    );

Future<void> settle(WidgetTester tester) async {
  for (var i = 0; i < 5; i++) {
    await tester.pump(const Duration(milliseconds: 50));
  }
}

Future<List<Uri>> pumpScreen(
  WidgetTester tester,
  LinkInspectorService service, {
  bool camera = true,
  bool active = true,
}) async {
  tester.view.physicalSize = const Size(900, 2400);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);

  final opened = <Uri>[];
  await tester.pumpWidget(MaterialApp(
    theme: buildTheme(),
    home: Scaffold(
      body: QrScannerScreen(
        service: service,
        active: active,
        cameraSupported: camera,
        launcher: (uri) async {
          opened.add(uri);
          return true;
        },
        cameraBuilder: (context, onCode) => Center(
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            TextButton(
              key: const Key('qr-link'),
              onPressed: () => onCode('http://192.168.1.5/login'),
              child: const Text('fake qr link'),
            ),
            TextButton(
              key: const Key('qr-text'),
              onPressed: () => onCode('WIFI-GUEST-2026 guest network'),
              child: const Text('fake qr text'),
            ),
          ]),
        ),
      ),
    ),
  ));
  await settle(tester);
  return opened;
}

Future<void> checkLink(WidgetTester tester, String link) async {
  await tester.enterText(find.byType(TextField), link);
  await tester.tap(find.text('Check link'));
  await settle(tester);
}

void main() {
  setUp(() => SharedPreferences.setMockInitialValues({}));

  testWidgets('starts with the camera off and no verdict', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_no_signs.json'));
    expect(find.text('Check a link'), findsOneWidget);
    expect(find.text('Scan QR code'), findsOneWidget);
    expect(find.text('fake qr link'), findsNothing);
    expect(find.textContaining('Safe'), findsNothing);
  });

  testWidgets('Safe verdict: open stays disabled until reviewed, then opens without a dialog', (tester) async {
    final opened = await pumpScreen(tester, serviceReturning('web_check_no_signs.json'));
    await checkLink(tester, 'https://github.com/');

    expect(find.text('Safe: no warning signs'), findsOneWidget);
    expect(find.textContaining('Only the site address was sent'), findsOneWidget);
    expect(find.text('Not checked'), findsOneWidget);

    final button = find.widgetWithText(FilledButton, 'Open in browser');
    expect(tester.widget<FilledButton>(button).onPressed, isNull);

    await tester.tap(find.byType(CheckboxListTile));
    await settle(tester);
    await tester.tap(button);
    await settle(tester);

    expect(find.byType(AlertDialog), findsNothing);
    expect(opened.single.toString(), 'https://github.com/');
  });

  testWidgets('Suspicious verdict shows reasons and asks again before opening', (tester) async {
    final opened = await pumpScreen(tester, serviceReturning('web_check_warn_ip.json'));
    await checkLink(tester, 'http://192.168.1.5/');

    expect(find.text('Suspicious'), findsOneWidget);
    expect(find.textContaining('numeric address'), findsOneWidget);
    expect(find.textContaining('does not use HTTPS'), findsOneWidget);

    await tester.tap(find.byType(CheckboxListTile));
    await settle(tester);
    await tester.tap(find.widgetWithText(OutlinedButton, 'Open in browser'));
    await settle(tester);

    expect(find.text('Open a flagged link?'), findsOneWidget);
    await tester.tap(find.text('Don\'t open'));
    await settle(tester);
    expect(opened, isEmpty);

    await tester.tap(find.widgetWithText(OutlinedButton, 'Open in browser'));
    await settle(tester);
    await tester.tap(find.text('Open anyway'));
    await settle(tester);
    expect(opened.single.host, '192.168.1.5');
  });

  testWidgets('Blocked verdict is red, names the list and still needs confirmation', (tester) async {
    final opened = await pumpScreen(tester, serviceReturning('web_check_block_list.json'));
    await checkLink(tester, 'https://evil.example/');

    expect(find.text('Phishing risk: blocked'), findsOneWidget);
    expect(find.textContaining('Your block list: evil.example'), findsOneWidget);
    final title = tester.widget<Text>(find.text('Phishing risk: blocked'));
    expect(title.style!.color, CsColors.red);

    await tester.tap(find.byType(CheckboxListTile));
    await settle(tester);
    await tester.tap(find.widgetWithText(OutlinedButton, 'Open in browser'));
    await settle(tester);
    expect(find.text('Open a blocked link?'), findsOneWidget);
    expect(opened, isEmpty);
  });

  testWidgets('offline: falls back to on-device checks and says so', (tester) async {
    await pumpScreen(tester, serviceReturning(null));
    await checkLink(tester, 'http://192.168.1.5/login');

    expect(find.text('Suspicious'), findsOneWidget);
    expect(find.textContaining('Checked on this device only'), findsOneWidget);
    expect(find.textContaining('could not be reached'), findsOneWidget);
    expect(find.textContaining('block lists'), findsOneWidget);
  });

  testWidgets('text that is not a link gets a plain message, not a verdict', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_no_signs.json'));
    await checkLink(tester, 'hello world');

    expect(find.textContaining('This is text, not a web link'), findsOneWidget);
    expect(find.text('Open in browser'), findsNothing);
  });

  testWidgets('a javascript: link is blocked and cannot be opened', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_no_signs.json'));
    await checkLink(tester, 'javascript:alert(1)');

    expect(find.text('Phishing risk: blocked'), findsOneWidget);
    expect(find.text('Open in browser'), findsNothing);
    expect(find.textContaining('cannot be opened from here'), findsOneWidget);
  });

  testWidgets('scanning a QR code with the camera checks it and turns the camera off', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_warn_ip.json'));

    await tester.tap(find.text('Scan QR code'));
    await settle(tester);
    expect(find.text('Stop camera'), findsOneWidget);

    await tester.tap(find.byKey(const Key('qr-link')));
    await settle(tester);

    expect(find.text('Suspicious'), findsOneWidget);
    expect(find.byKey(const Key('qr-link')), findsNothing);
    expect(find.text('Scan QR code'), findsOneWidget);
  });

  testWidgets('a QR code holding plain text is explained, not judged', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_no_signs.json'));
    await tester.tap(find.text('Scan QR code'));
    await settle(tester);
    await tester.tap(find.byKey(const Key('qr-text')));
    await settle(tester);

    expect(find.textContaining('This is text, not a web link'), findsOneWidget);
  });

  testWidgets('the camera is not shown while the tab is hidden', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_no_signs.json'), active: false);
    await tester.tap(find.text('Scan QR code'));
    await settle(tester);
    expect(find.byKey(const Key('qr-link')), findsNothing);
  });

  testWidgets('without a phone camera it offers paste only', (tester) async {
    await pumpScreen(tester, serviceReturning('web_check_no_signs.json'), camera: false);
    expect(find.text('Scan QR code'), findsNothing);
    expect(find.textContaining('available in the phone app'), findsOneWidget);
    expect(find.text('Paste URL'), findsOneWidget);
  });

  testWidgets('is reachable from the app navigation and Settings still works', (tester) async {
    tester.view.physicalSize = const Size(1280, 3000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    final state = AppState(
      api: ApiClient(httpClient: MockClient((_) async => http.Response('{"error":"nf"}', 404)))
        ..configure(baseUrl: 'http://127.0.0.1:3999'),
    );
    addTearDown(state.dispose);
    await state.init();

    await tester.pumpWidget(MaterialApp(theme: buildTheme(), home: Shell(state: state)));
    await settle(tester);

    await tester.tap(find.text('Links'));
    await settle(tester);
    expect(find.text('Check a link'), findsOneWidget);

    await tester.tap(find.text('Settings'));
    await settle(tester);
    expect(find.text('Server connection'), findsWidgets);
  });
}
