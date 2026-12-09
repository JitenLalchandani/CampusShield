import 'dart:convert';
import 'dart:io';

import 'package:campusshield_app/api.dart';
import 'package:campusshield_app/app_state.dart';
import 'package:campusshield_app/fullscan_models.dart';
import 'package:campusshield_app/screens/device_scan_screen.dart';
import 'package:campusshield_app/theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:shared_preferences/shared_preferences.dart';

String raw(String name) => File('test/fixtures/$name').readAsStringSync();
Map<String, dynamic> fixture(String name) => jsonDecode(raw(name)) as Map<String, dynamic>;

/// The scan the phone builds for itself. Matches test/fixtures/mobilescan_request.json.
DeviceScanResult localAudit() => DeviceScanResult(
      id: 'mobile-1796724002000',
      mode: 'mobile_audit',
      deviceType: 'android',
      startedAt: DateTime.utc(2026, 12, 8, 10, 0, 0),
      finishedAt: DateTime.utc(2026, 12, 8, 10, 0, 2),
      overallStatus: 'at_risk',
      score: 85,
      openCount: 1,
      findingsCount: 1,
      findings: const [
        DeviceFinding(
          id: 'mobile-dev-mode',
          category: 'settings',
          severity: 'medium',
          title: 'Developer options are on',
          reason: 'USB debugging lets a connected computer read this phone.',
          evidence: 'SafeDevice.isDevelopmentModeEnable == true',
          targetPath: null,
          pid: null,
          exe: null,
          sha256: null,
          runningPids: <int>[],
          allowedActions: <String>[],
          steps: <String>['Turn off developer options in Settings.'],
          guide: null,
          dismissed: false,
          resolved: null,
        ),
      ],
      notChecked: const [
        NotChecked(id: 'mobile-os-patch', title: 'OS patch level', reason: 'Not exposed on this device.'),
      ],
      coverage: const ScanCoverage(
        roots: ['device_integrity', 'auth_posture', 'os_patch'],
        filesScanned: 3,
        permissionSkipped: 0,
        protectedSkipped: 0,
        truncated: false,
        stopReason: null,
      ),
      cancelled: false,
      findingsTruncated: false,
    );

http.Response json(String name, [int status = 200]) =>
    http.Response(raw(name), status, headers: {'content-type': 'application/json'});

ApiClient clientFor(http.Client mock) =>
    ApiClient(httpClient: mock)..configure(baseUrl: 'http://127.0.0.1:3999');

void main() {
  setUp(() => SharedPreferences.setMockInitialValues({}));

  group('request body', () {
    test('matches the body the real backend accepted', () {
      expect(jsonDecode(jsonEncode(localAudit().toJson())), fixture('mobilescan_request.json'));
    });

    test('carries no file path, process id, hash or action', () {
      final finding = (localAudit().toJson()['findings'] as List).single as Map<String, dynamic>;
      for (final key in ['targetPath', 'pid', 'exe', 'sha256', 'runningPids', 'allowedActions', 'dismissed', 'resolved']) {
        expect(finding.containsKey(key), isFalse, reason: key);
      }
    });

    test('times are sent in UTC', () {
      final body = localAudit().toJson();
      expect(body['startedAt'], '2026-12-08T10:00:00.000Z');
      expect(body['finishedAt'], endsWith('Z'));
    });
  });

  group('submitMobileScan', () {
    test('posts to /api/mobilescan and returns the saved scan with the server id', () async {
      late http.Request seen;
      final api = clientFor(MockClient((req) async {
        seen = req;
        return json('mobilescan_saved.json', 201);
      }));

      final saved = await api.submitMobileScan(localAudit());

      expect(seen.method, 'POST');
      expect(seen.url.path, '/api/mobilescan');
      expect(jsonDecode(seen.body), fixture('mobilescan_request.json'));
      expect(saved.id, fixture('mobilescan_saved.json')['scan']['id']);
      expect(saved.id, isNot(localAudit().id));
      expect(saved.mode, 'mobile_audit');
      expect(saved.findings.single.allowedActions, isEmpty);
      expect(saved.findings.single.isCleanable, isFalse);
    });

    test('sending it again returns the one already saved', () async {
      final api = clientFor(MockClient((_) async => json('mobilescan_duplicate.json')));
      final saved = await api.submitMobileScan(localAudit());
      expect(saved.id, fixture('mobilescan_saved.json')['scan']['id']);
    });

    test('an invalid scan surfaces the server reason', () async {
      final api = clientFor(MockClient((_) async => json('mobilescan_error_invalid.json', 400)));
      await expectLater(
        api.submitMobileScan(localAudit()),
        throwsA(isA<ApiException>()
            .having((e) => e.status, 'status', 400)
            .having((e) => e.message, 'message', 'mode must be mobile_audit.')),
      );
    });

    test('a read-only viewer is refused with 403', () async {
      final api = clientFor(MockClient((_) async => json('mobilescan_error_viewer.json', 403)));
      await expectLater(
        api.submitMobileScan(localAudit()),
        throwsA(isA<ApiException>().having((e) => e.status, 'status', 403)),
      );
    });

    test('an unreachable server is status 0', () async {
      final api = clientFor(MockClient((_) async => throw const SocketException('down')));
      await expectLater(
        api.submitMobileScan(localAudit()),
        throwsA(isA<ApiException>().having((e) => e.status, 'status', 0)),
      );
    });
  });

  group('screen', () {
    late _Server server;

    Future<void> settle(WidgetTester tester) async {
      for (var i = 0; i < 6; i++) {
        await tester.pump(const Duration(milliseconds: 50));
      }
    }

    Future<void> pumpScreen(WidgetTester tester, {bool mobile = true}) async {
      tester.view.physicalSize = const Size(900, 3000);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      final state = AppState(api: clientFor(server.client()));
      addTearDown(state.dispose);

      await tester.pumpWidget(MaterialApp(
        theme: buildTheme(),
        home: Scaffold(
          body: DeviceScanScreen(
            state: state,
            pollInterval: const Duration(milliseconds: 10),
            mobilePlatform: mobile,
            mobileAudit: () async => localAudit(),
          ),
        ),
      ));
      await settle(tester);
    }

    setUp(() => server = _Server());

    testWidgets('a phone scan is saved to the server and the history refreshes', (tester) async {
      await pumpScreen(tester);
      expect(find.text('No saved scans yet.'), findsOneWidget);
      final before = server.count('GET /api/fullscan/history');

      await tester.tap(find.text('Start quick scan'));
      await settle(tester);

      expect(server.posted, hasLength(1));
      expect(server.posted.single, fixture('mobilescan_request.json'));
      expect(server.count('GET /api/fullscan/history'), before + 1);
      expect(find.text('Developer options are on'), findsOneWidget);
      expect(find.textContaining('saved on this phone only'), findsNothing);

      final savedId = fixture('mobilescan_saved.json')['scan']['id'] as String;
      expect(find.byKey(ValueKey('history-$savedId')), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('offline: the local result still shows, with a notice and no history refresh', (tester) async {
      server.online = false;
      await pumpScreen(tester);
      final before = server.count('GET /api/fullscan/history');

      await tester.tap(find.text('Start quick scan'));
      await settle(tester);

      expect(find.text('Developer options are on'), findsOneWidget);
      expect(find.textContaining('saved on this phone only'), findsOneWidget);
      expect(server.count('GET /api/fullscan/history'), before);
      expect(find.text('Try saving again'), findsOneWidget);
    });

    testWidgets('trying again after the server is back saves it and clears the notice', (tester) async {
      server.online = false;
      await pumpScreen(tester);
      await tester.tap(find.text('Start quick scan'));
      await settle(tester);
      expect(find.textContaining('saved on this phone only'), findsOneWidget);

      server.online = true;
      await tester.tap(find.text('Try saving again'));
      await settle(tester);

      expect(find.textContaining('saved on this phone only'), findsNothing);
      expect(server.posted, hasLength(1));
      final savedId = fixture('mobilescan_saved.json')['scan']['id'] as String;
      expect(find.byKey(ValueKey('history-$savedId')), findsOneWidget);
    });

    testWidgets('a refusal from the server is shown without hiding the scan', (tester) async {
      server.refuse = true;
      await pumpScreen(tester);
      await tester.tap(find.text('Start quick scan'));
      await settle(tester);

      expect(find.text('Developer options are on'), findsOneWidget);
      expect(find.textContaining('the server did not save it'), findsNothing);
      expect(find.textContaining('was not saved to the server'), findsOneWidget);
      expect(find.textContaining('account owner or the admin token'), findsOneWidget);
    });

    testWidgets('a desktop scan never posts to /api/mobilescan', (tester) async {
      await pumpScreen(tester, mobile: false);
      await tester.tap(find.text('Start quick scan'));
      await settle(tester);

      expect(server.count('POST /api/fullscan/start'), 1);
      expect(server.count('POST /api/mobilescan'), 0);
    });
  });
}

/// A stand-in for the CampusShield server that records what it was sent.
class _Server {
  bool online = true;
  bool refuse = false;
  bool saved = false;
  final calls = <String>[];
  final posted = <Map<String, dynamic>>[];

  int count(String call) => calls.where((c) => c == call).length;

  http.Client client() => MockClient.streaming((request, _) async {
        final key = '${request.method} ${request.url.path}';
        calls.add(key);

        http.StreamedResponse reply(String text, [int status = 200]) => http.StreamedResponse(
              Stream.value(utf8.encode(text)),
              status,
              headers: {'content-type': 'application/json'},
            );

        switch (key) {
          case 'POST /api/mobilescan':
            if (!online) throw const SocketException('down');
            if (refuse) return reply(raw('mobilescan_error_viewer.json'), 403);
            posted.add(jsonDecode((request as http.Request).body) as Map<String, dynamic>);
            saved = true;
            return reply(raw('mobilescan_saved.json'), 201);
          case 'GET /api/fullscan/progress':
            return reply(raw('fullscan_progress_idle.json'));
          case 'GET /api/fullscan/history':
            return reply(saved ? raw('fullscan_history_mobile.json') : '{"scans":[]}');
          case 'GET /api/fullscan/result':
            return reply(raw('fullscan_result.json'));
          case 'POST /api/fullscan/start':
            return reply(raw('fullscan_progress_scanning.json'), 202);
          case 'GET /api/fullscan/events':
            return http.StreamedResponse(Stream.value(utf8.encode('{}')), 429);
        }
        return reply('{"error":"not found"}', 404);
      });
}
