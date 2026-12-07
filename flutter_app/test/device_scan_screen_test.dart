import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:campusshield_app/api.dart';
import 'package:campusshield_app/app_state.dart';
import 'package:campusshield_app/fullscan_models.dart';
import 'package:campusshield_app/screens/device_scan_screen.dart';
import 'package:campusshield_app/screens/shell.dart';
import 'package:campusshield_app/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';

String raw(String name) => File('test/fixtures/$name').readAsStringSync();

http.StreamedResponse body(String text, [int status = 200]) => http.StreamedResponse(
      Stream.value(utf8.encode(text)),
      status,
      headers: {'content-type': 'application/json; charset=utf-8'},
    );

class Backend {
  final calls = <String>[];
  final queries = <Map<String, String>>[];
  Map<String, dynamic>? lastBody;
  String progress = 'fullscan_progress_idle.json';
  String history = 'fullscan_history.json';
  String? historyText;
  String result = 'fullscan_result.json';
  String? remediate;
  int remediateStatus = 200;
  String? startError;
  StreamController<List<int>>? events;

  http.Client client() => MockClient.streaming((request, bodyStream) async {
        final path = request.url.path;
        calls.add('${request.method} $path');
        queries.add(request.url.queryParameters);

        if (request is http.Request && request.body.isNotEmpty) {
          lastBody = jsonDecode(request.body) as Map<String, dynamic>;
        }

        switch (path) {
          case '/api/fullscan/events':
            if (events == null) return http.StreamedResponse(Stream.value(utf8.encode('{}')), 429);
            return http.StreamedResponse(events!.stream, 200, headers: {'content-type': 'text/event-stream'});
          case '/api/fullscan/progress':
            return body(raw(progress));
          case '/api/fullscan/history':
            return body(historyText ?? raw(history));
          case '/api/fullscan/result':
            return body(raw(result));
          case '/api/fullscan/start':
            return startError != null ? body(startError!, 400) : body(raw('fullscan_progress_scanning.json'), 202);
          case '/api/scan/cancel':
            return body(raw('scan_cancel.json'));
          case '/api/remediate':
            return body(remediate ?? raw('remediate_quarantine_warning.json'), remediateStatus);
        }
        return body('{"error":"not found"}', 404);
      });

  void emit(String event, String fixture) {
    final data = jsonEncode(jsonDecode(raw(fixture)));
    events!.add(utf8.encode('event: $event\ndata: $data\n\n'));
  }
}

Future<void> settle(WidgetTester tester) async {
  for (var i = 0; i < 6; i++) {
    await tester.pump(const Duration(milliseconds: 50));
  }
}

Future<void> pumpScreen(WidgetTester tester, Backend backend) async {
  tester.view.physicalSize = const Size(1280, 3000);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.reset);

  final state = AppState(api: ApiClient(httpClient: backend.client())
    ..configure(baseUrl: 'http://127.0.0.1:3999'));
  addTearDown(state.dispose);

  await tester.pumpWidget(MaterialApp(
    theme: buildTheme(),
    home: Scaffold(
      body: DeviceScanScreen(state: state, pollInterval: const Duration(milliseconds: 10)),
    ),
  ));
  await settle(tester);
}

void main() {
  setUp(() => SharedPreferences.setMockInitialValues({}));

  testWidgets('shows the latest saved scan, its findings and what was not checked', (tester) async {
    final backend = Backend();
    await pumpScreen(tester, backend);

    expect(find.text('Device scan'), findsOneWidget);
    expect(find.text('Scan result'), findsOneWidget);
    expect(find.text('Critical'), findsWidgets);
    expect(find.text('30'), findsOneWidget);
    expect(find.text('install.sh'), findsOneWidget);
    expect(find.text('FileVault is off'), findsOneWidget);
    expect(find.textContaining('Network audit:'), findsOneWidget);
    expect(find.text('Cancel scan'), findsNothing);
    expect(backend.queries.any((q) => q['id'] != null), isTrue);
    expect(tester.takeException(), isNull);
  });

  testWidgets('history lists saved scans and opens one by id', (tester) async {
    final backend = Backend();
    await pumpScreen(tester, backend);

    final first = (jsonDecode(raw('fullscan_history.json'))['scans'] as List).first as Map<String, dynamic>;
    expect(find.text('Scan history'), findsOneWidget);
    expect(find.text('1 saved'), findsOneWidget);

    backend.queries.clear();
    await tester.tap(find.byKey(ValueKey('history-${first['id']}')));
    await settle(tester);

    expect(backend.queries.single['id'], first['id']);
    expect(tester.takeException(), isNull);
  });

  testWidgets('history never shows more than 50 scans', (tester) async {
    final base = (jsonDecode(raw('fullscan_history.json'))['scans'] as List).first as Map<String, dynamic>;
    final scans = List.generate(60, (i) {
      final entry = Map<String, dynamic>.from(base)
        ..['id'] = 'scan-$i'
        ..['scanId'] = 'scan-$i'
        ..['startedAt'] = DateTime.utc(2026, 1, 1).add(Duration(hours: i)).toIso8601String();
      return entry;
    });
    final backend = Backend()..historyText = jsonEncode({'scans': scans});
    await pumpScreen(tester, backend);

    expect(find.text('$kMaxScanHistory saved'), findsOneWidget);
    expect(find.byKey(const ValueKey('history-scan-59')), findsOneWidget);
    expect(find.byKey(const ValueKey('history-scan-9')), findsNothing);
  });

  testWidgets('shows live progress and cancels into a partial, unverified result', (tester) async {
    final backend = Backend()
      ..progress = 'fullscan_progress_scanning.json'
      ..events = StreamController<List<int>>();
    addTearDown(backend.events!.close);
    await pumpScreen(tester, backend);

    backend.emit('progress', 'fullscan_progress_scanning.json');
    await settle(tester);

    expect(find.text('Scan progress'), findsOneWidget);
    expect(find.text('Scanning'), findsOneWidget);
    expect(find.text('Cancel scan'), findsOneWidget);
    expect(find.textContaining('Start'), findsNothing);

    backend.result = 'fullscan_result_cancelled.json';
    await tester.tap(find.text('Cancel scan'));
    await settle(tester);
    expect(backend.calls, contains('POST /api/scan/cancel'));

    backend.emit('done', 'fullscan_progress_cancelled.json');
    await settle(tester);

    expect(find.text('Cancelled'), findsOneWidget);
    expect(find.text('Not verified'), findsWidgets);
    expect(find.text('Not scored'), findsOneWidget);
    expect(find.textContaining('stopped early'), findsWidgets);
    expect(find.text('Safe'), findsNothing);
    expect(find.text('Cancel scan'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('falls back to polling when live progress is unavailable', (tester) async {
    final backend = Backend()..progress = 'fullscan_progress_scanning.json';
    await pumpScreen(tester, backend);

    expect(backend.calls, contains('GET /api/fullscan/events'));
    expect(find.text('Scanning'), findsOneWidget);

    backend.progress = 'fullscan_progress_done.json';
    await settle(tester);

    expect(find.text('Complete'), findsOneWidget);
    expect(find.text('Cancel scan'), findsNothing);
  });

  testWidgets('shows the server message when a scan cannot start', (tester) async {
    final backend = Backend()..startError = raw('error_device_mismatch.json');
    await pumpScreen(tester, backend);

    await tester.tap(find.text('Start quick scan'));
    await settle(tester);

    expect(find.textContaining('cannot scan a windows device'), findsOneWidget);
    expect(find.text('Cancel scan'), findsNothing);
  });

  testWidgets('asks for consent, then shows the Windows lock warning', (tester) async {
    final backend = Backend();
    await pumpScreen(tester, backend);

    await tester.tap(find.widgetWithText(FilledButton, 'Quarantine'));
    await settle(tester);

    expect(find.text('Quarantine this item?'), findsOneWidget);
    expect(backend.calls, isNot(contains('POST /api/remediate')));

    await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.text('Quarantine')));
    await settle(tester);

    expect(backend.lastBody!['confirmed'], isTrue);
    expect(backend.lastBody!['action'], 'quarantine');
    expect(find.textContaining('Windows permissions could not be locked'), findsOneWidget);
    expect(find.text('Action completed.'), findsOneWidget);
  });

  testWidgets('declining the consent dialog changes nothing', (tester) async {
    final backend = Backend();
    await pumpScreen(tester, backend);

    await tester.tap(find.widgetWithText(FilledButton, 'Quarantine'));
    await settle(tester);
    await tester.tap(find.text('Keep as is'));
    await settle(tester);

    expect(backend.calls, isNot(contains('POST /api/remediate')));
  });

  testWidgets('a failed action shows the server reason', (tester) async {
    final backend = Backend()..remediate = raw('remediate_not_found.json');
    await pumpScreen(tester, backend);

    await tester.tap(find.widgetWithText(FilledButton, 'Quarantine'));
    await settle(tester);
    await tester.tap(find.descendant(of: find.byType(AlertDialog), matching: find.text('Quarantine')));
    await settle(tester);

    expect(find.textContaining('not in the latest scan'), findsOneWidget);
  });

  testWidgets('is reachable from the app navigation', (tester) async {
    tester.view.physicalSize = const Size(1280, 3000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    final backend = Backend();
    final state = AppState(api: ApiClient(httpClient: backend.client())
      ..configure(baseUrl: 'http://127.0.0.1:3999'));
    addTearDown(state.dispose);
    await state.init();

    await tester.pumpWidget(MaterialApp(theme: buildTheme(), home: Shell(state: state)));
    await settle(tester);

    await tester.tap(find.text('Device'));
    await settle(tester);

    expect(find.text('Device scan'), findsOneWidget);
  });
}
