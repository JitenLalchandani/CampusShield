import 'dart:convert';
import 'dart:io';

import 'package:campusshield_app/api.dart';
import 'package:campusshield_app/fullscan_models.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

String raw(String name) => File('test/fixtures/$name').readAsStringSync();

http.Response json(String name, [int status = 200]) =>
    http.Response(raw(name), status, headers: {'content-type': 'application/json'});

ApiClient clientFor(MockClient mock) =>
    ApiClient(httpClient: mock)..configure(baseUrl: 'http://127.0.0.1:3999');

void main() {
  group('parseSseStream', () {
    test('reads recorded events, skipping keep-alive comments', () async {
      final bytes = Stream.value(utf8.encode(': keep-alive\n\n${raw('fullscan_events.txt')}'));
      final events = await parseSseStream(bytes).toList();
      expect(events, isNotEmpty);
      expect(events.first.event, 'progress');
      expect(events.last.event, 'done');
      for (final e in events) {
        expect(() => jsonDecode(e.data), returnsNormally);
      }
    });

    test('handles events split across chunks', () async {
      final text = 'event: progress\ndata: {"status":"idle"}\n\n';
      final chunks = [text.substring(0, 12), text.substring(12)].map(utf8.encode);
      final events = await parseSseStream(Stream.fromIterable(chunks)).toList();
      expect(events.single.data, '{"status":"idle"}');
    });
  });

  group('history', () {
    test('requests the capped limit and parses scans', () async {
      late http.BaseRequest seen;
      final api = clientFor(MockClient((req) async {
        seen = req;
        return json('fullscan_history.json');
      }));

      final scans = await api.deviceScanHistory();
      expect(seen.url.path, '/api/fullscan/history');
      expect(seen.url.queryParameters['limit'], '$kMaxScanHistory');
      expect(scans, isNotEmpty);
      expect(scans.length, lessThanOrEqualTo(kMaxScanHistory));
    });

    test('clamps an oversized limit to 50', () async {
      late http.BaseRequest seen;
      final api = clientFor(MockClient((req) async {
        seen = req;
        return json('fullscan_history.json');
      }));
      await api.deviceScanHistory(limit: 500);
      expect(seen.url.queryParameters['limit'], '50');
    });

    test('fetches a saved scan by id', () async {
      late http.BaseRequest seen;
      final api = clientFor(MockClient((req) async {
        seen = req;
        return json('fullscan_result.json');
      }));
      final result = await api.deviceScanResult(id: 'abc');
      expect(seen.url.queryParameters['id'], 'abc');
      expect(result.findings, isNotEmpty);
    });

    test('404 for an unknown scan becomes an ApiException', () async {
      final api = clientFor(MockClient((_) async =>
          http.Response('{"error":"No device scan has finished yet."}', 404)));
      expect(
        api.deviceScanResult(id: 'nope'),
        throwsA(isA<ApiException>().having((e) => e.status, 'status', 404)),
      );
    });
  });

  group('cancel', () {
    test('posts to /api/scan/cancel and returns cancelled progress', () async {
      final paths = <String>[];
      final api = clientFor(MockClient((req) async {
        paths.add('${req.method} ${req.url.path}');
        if (req.url.path == '/api/scan/cancel') return json('scan_cancel.json');
        return json('fullscan_progress_cancelled.json');
      }));

      final progress = await api.cancelDeviceScan();
      expect(paths.first, 'POST /api/scan/cancel');
      expect(progress.isCancelled, isTrue);
    });

    test('surfaces a server error', () async {
      final api = clientFor(MockClient((_) async =>
          http.Response('{"error":"No scan is running."}', 409)));
      expect(api.cancelDeviceScan(), throwsA(isA<ApiException>()));
    });
  });

  group('start errors', () {
    test('device_mismatch carries its code and message', () async {
      final api = clientFor(MockClient((_) async => json('error_device_mismatch.json', 400)));
      await expectLater(
        api.startDeviceScan(deviceType: 'windows'),
        throwsA(isA<ApiException>()
            .having((e) => e.code, 'code', 'device_mismatch')
            .having((e) => e.message, 'message', contains('cannot scan'))),
      );
    });

    test('unreachable server gives a plain message', () async {
      final api = clientFor(MockClient((_) async => throw const SocketException('down')));
      await expectLater(
        api.deviceScanProgress(),
        throwsA(isA<ApiException>().having((e) => e.status, 'status', 0)),
      );
    });
  });

  group('remediate', () {
    test('sends the consent flag and returns the ACL warning', () async {
      late Map<String, dynamic> body;
      final api = clientFor(MockClient((req) async {
        body = jsonDecode((req as http.Request).body) as Map<String, dynamic>;
        return json('remediate_quarantine_warning.json');
      }));

      final r = await api.remediate(findingIds: ['c5f6f407-1'], action: 'quarantine', confirmed: true);
      expect(body['confirmed'], isTrue);
      expect(body['findingIds'], ['c5f6f407-1']);
      expect(body['action'], 'quarantine');
      expect(r.allSucceeded, isTrue);
      expect(r.hasWarnings, isTrue);
    });

    test('unconfirmed requests fail with confirmation_required', () async {
      final api = clientFor(MockClient((_) async => json('error_confirmation_required.json', 400)));
      await expectLater(
        api.remediate(findingIds: ['x'], action: 'delete', confirmed: false),
        throwsA(isA<ApiException>().having((e) => e.code, 'code', 'confirmation_required')),
      );
    });

    test('per-finding failures come back as results, not exceptions', () async {
      final api = clientFor(MockClient((_) async => json('remediate_not_found.json')));
      final r = await api.remediate(findingIds: ['gone'], action: 'quarantine', confirmed: true);
      expect(r.allSucceeded, isFalse);
      expect(r.failures, isNotEmpty);
    });

    test('restore uses quarantineIds', () async {
      late Map<String, dynamic> body;
      final api = clientFor(MockClient((req) async {
        body = jsonDecode((req as http.Request).body) as Map<String, dynamic>;
        return json('remediate_dismiss.json');
      }));
      await api.manageDeviceQuarantine(quarantineIds: ['q1'], action: 'restore', confirmed: true);
      expect(body['quarantineIds'], ['q1']);
      expect(body['action'], 'restore');
    });
  });

  group('watchDeviceScan', () {
    test('streams events until done', () async {
      final api = clientFor(MockClient.streaming((req, _) async {
        expect(req.url.path, '/api/fullscan/events');
        return http.StreamedResponse(
          Stream.value(utf8.encode(raw('fullscan_events.txt'))),
          200,
          headers: {'content-type': 'text/event-stream'},
        );
      }));

      final updates = await api.watchDeviceScan().toList();
      expect(updates.length, greaterThan(1));
      expect(updates.last.isTerminal, isTrue);
    });

    test('falls back to polling when the stream is unavailable', () async {
      var polls = 0;
      final api = clientFor(MockClient.streaming((req, _) async {
        if (req.url.path == '/api/fullscan/events') {
          return http.StreamedResponse(Stream.value(utf8.encode('{}')), 429);
        }
        polls++;
        final name = polls < 3 ? 'fullscan_progress_scanning.json' : 'fullscan_progress_done.json';
        return http.StreamedResponse(Stream.value(utf8.encode(raw(name))), 200);
      }));

      final updates = await api.watchDeviceScan(pollInterval: Duration.zero).toList();
      expect(polls, 3);
      expect(updates.last.status, 'complete');
    });

    test('falls back to polling when the stream drops before the end', () async {
      var polls = 0;
      final api = clientFor(MockClient.streaming((req, _) async {
        if (req.url.path == '/api/fullscan/events') {
          return http.StreamedResponse(
            Stream.value(utf8.encode('event: progress\ndata: ${raw('fullscan_progress_scanning.json').replaceAll('\n', '')}\n\n')),
            200,
          );
        }
        polls++;
        return http.StreamedResponse(Stream.value(utf8.encode(raw('fullscan_progress_cancelled.json'))), 200);
      }));

      final updates = await api.watchDeviceScan(pollInterval: Duration.zero).toList();
      expect(polls, 1);
      expect(updates.first.isRunning, isTrue);
      expect(updates.last.isCancelled, isTrue);
    });

    test('polling stops on idle', () async {
      final api = clientFor(MockClient((_) async => json('fullscan_progress_idle.json')));
      final updates = await api.watchDeviceScan(preferStream: false).toList();
      expect(updates.single.isIdle, isTrue);
    });
  });
}
