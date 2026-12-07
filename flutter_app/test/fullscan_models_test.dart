import 'dart:convert';
import 'dart:io';

import 'package:campusshield_app/fullscan_models.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> fixture(String name) =>
    jsonDecode(File('test/fixtures/$name').readAsStringSync()) as Map<String, dynamic>;

void main() {
  group('FullScanProgress', () {
    test('parses idle', () {
      final p = FullScanProgress.fromJson(fixture('fullscan_progress_idle.json'));
      expect(p.isIdle, isTrue);
      expect(p.id, isNull);
      expect(p.isTerminal, isFalse);
    });

    test('parses a running scan', () {
      final p = FullScanProgress.fromJson(fixture('fullscan_progress_scanning.json'));
      expect(p.isRunning, isTrue);
      expect(p.id, isNotNull);
      expect(p.startedAt, isNotNull);
      expect(p.finishedAt, isNull);
    });

    test('parses done and cancelled as terminal', () {
      final done = FullScanProgress.fromJson(fixture('fullscan_progress_done.json'));
      final cancelled = FullScanProgress.fromJson(fixture('fullscan_progress_cancelled.json'));
      expect(done.isTerminal, isTrue);
      expect(done.isCancelled, isFalse);
      expect(cancelled.isCancelled, isTrue);
      expect(cancelled.isTerminal, isTrue);
      expect(cancelled.finishedAt, isNotNull);
    });

    test('tolerates missing fields', () {
      final p = FullScanProgress.fromJson(<String, dynamic>{});
      expect(p.status, 'idle');
      expect(p.scannedCount, 0);
    });
  });

  group('DeviceScanResult', () {
    test('parses a finished scan with findings and not-checked reasons', () {
      final r = DeviceScanResult.fromJson(fixture('fullscan_result.json'));
      expect(r.id, isNotEmpty);
      expect(r.findings, isNotEmpty);
      expect(r.findingsCount, r.findings.length);
      expect(r.cancelled, isFalse);
      for (final n in r.notChecked) {
        expect(n.reason, isNotEmpty);
      }
      for (final f in r.findings) {
        expect(f.id, isNotEmpty);
        expect(f.allowedActions, isNotEmpty);
      }
    });

    test('a cancelled scan is partial and unverified, never safe', () {
      final r = DeviceScanResult.fromJson(fixture('fullscan_result_cancelled.json'));
      expect(r.cancelled, isTrue);
      expect(r.isPartial, isTrue);
      expect(r.isUnverified, isTrue);
      expect(r.isSafe, isFalse);
      expect(r.score, isNull);
      expect(r.coverage.wasCancelled, isTrue);
    });

    test('open findings exclude dismissed and resolved ones', () {
      final f = DeviceFinding.fromJson({
        'id': 'a',
        'category': 'file',
        'severity': 'HIGH',
        'allowedActions': ['quarantine', 'dismiss'],
        'dismissed': true,
      });
      expect(f.severity, 'high');
      expect(f.isOpen, isFalse);
      expect(f.isCleanable, isFalse);
      expect(f.allows('quarantine'), isTrue);
    });

    test('guided findings are not cleanable', () {
      final f = DeviceFinding.fromJson({
        'id': 'g',
        'category': 'guided',
        'allowedActions': ['settings_guide', 'dismiss'],
        'steps': ['Open Settings'],
      });
      expect(f.isGuided, isTrue);
      expect(f.isCleanable, isFalse);
      expect(f.steps, ['Open Settings']);
    });
  });

  group('scan history', () {
    test('parses the recorded history without findings', () {
      final scans = parseScanHistory(fixture('fullscan_history.json'));
      expect(scans, isNotEmpty);
      expect(scans.first.findings, isEmpty);
      expect(scans.first.findingsCount, greaterThanOrEqualTo(0));
    });

    test('is newest first and capped at $kMaxScanHistory', () {
      final base = (fixture('fullscan_history.json')['scans'] as List).first as Map<String, dynamic>;
      final scans = List.generate(kMaxScanHistory + 10, (i) {
        final entry = Map<String, dynamic>.from(base);
        entry['id'] = 'scan-$i';
        entry['scanId'] = 'scan-$i';
        entry['startedAt'] = DateTime.utc(2026, 1, 1).add(Duration(hours: i)).toIso8601String();
        return entry;
      });

      final parsed = parseScanHistory({'scans': scans});
      expect(parsed.length, kMaxScanHistory);
      expect(parsed.first.id, 'scan-${kMaxScanHistory + 9}');
      expect(parsed.last.id, 'scan-10');
    });

    test('empty or malformed payloads give an empty list', () {
      expect(parseScanHistory(null), isEmpty);
      expect(parseScanHistory({'scans': 'nope'}), isEmpty);
    });
  });

  group('remediation', () {
    test('surfaces the ACL warning while the action still succeeded', () {
      final r = RemediationResponse.fromJson(fixture('remediate_quarantine_warning.json'));
      expect(r.allSucceeded, isTrue);
      expect(r.hasWarnings, isTrue);
      expect(r.warnings.single, contains('Windows permissions'));
      expect(r.results.single.quarantineId, isNotNull);
      expect(r.overallStatus, 'at_risk');
      expect(r.score, 80);
    });

    test('dismiss succeeds without warnings', () {
      final r = RemediationResponse.fromJson(fixture('remediate_dismiss.json'));
      expect(r.allSucceeded, isTrue);
      expect(r.hasWarnings, isFalse);
    });

    test('a missing finding is a failure with a code', () {
      final r = RemediationResponse.fromJson(fixture('remediate_not_found.json'));
      expect(r.allSucceeded, isFalse);
      expect(r.failures, isNotEmpty);
      expect(r.failures.first.code, isNotNull);
    });
  });

  group('quarantine', () {
    test('parses entries and flags a failed lock', () {
      final entries = (fixture('fullscan_quarantine.json')['entries'] as List)
          .map((e) => DeviceQuarantineEntry.fromJson(Map<String, dynamic>.from(e as Map)))
          .toList();
      expect(entries.single.name, 'install.sh');
      expect(entries.single.aclWarning, isTrue);
      expect(entries.single.acl!.supported, isTrue);
    });
  });
}
