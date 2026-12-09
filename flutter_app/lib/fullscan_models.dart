// Models for the desktop full-device scan: live progress, saved results, history,
// remediation outcomes and quarantine entries.

/// The server keeps at most this many saved scans.
const int kMaxScanHistory = 50;

int _int(dynamic value, [int fallback = 0]) =>
    value is num ? value.toInt() : int.tryParse('$value') ?? fallback;

int? _intOrNull(dynamic value) =>
    value == null ? null : (value is num ? value.toInt() : int.tryParse('$value'));

String _str(dynamic value, [String fallback = '']) =>
    value == null ? fallback : '$value';

String? _strOrNull(dynamic value) => value == null ? null : '$value';

DateTime? _time(dynamic value) =>
    value is String && value.isNotEmpty ? DateTime.tryParse(value)?.toLocal() : null;

Map<String, dynamic> _obj(dynamic value) =>
    value is Map ? Map<String, dynamic>.from(value) : <String, dynamic>{};

List<Map<String, dynamic>> _objects(dynamic value) => value is List
    ? value.whereType<Map>().map((item) => Map<String, dynamic>.from(item)).toList()
    : <Map<String, dynamic>>[];

List<String> _strings(dynamic value) =>
    value is List ? value.map((item) => '$item').toList() : <String>[];

/// Where a scan is: `idle`, `scanning`, `complete`, `cancelled` or `failed`.
class FullScanProgress {
  const FullScanProgress({
    required this.id,
    required this.status,
    required this.mode,
    required this.deviceType,
    required this.scannedCount,
    required this.currentPath,
    required this.findingsCount,
    required this.phase,
    required this.startedAt,
    required this.finishedAt,
    required this.error,
  });

  final String? id;
  final String status;
  final String? mode;
  final String? deviceType;
  final int scannedCount;
  final String? currentPath;
  final int findingsCount;
  final String? phase;
  final DateTime? startedAt;
  final DateTime? finishedAt;
  final String? error;

  bool get isIdle => status == 'idle';
  bool get isRunning => status == 'scanning';
  bool get isTerminal => status == 'complete' || status == 'cancelled' || status == 'failed';
  bool get isCancelled => status == 'cancelled';
  bool get isFailed => status == 'failed';

  /// A stop was requested and the server is wrapping up.
  bool get isStopping => isRunning && phase == 'stopping';

  factory FullScanProgress.fromJson(Map<String, dynamic> json) => FullScanProgress(
        id: _strOrNull(json['id']),
        status: _str(json['status'], 'idle'),
        mode: _strOrNull(json['mode']),
        deviceType: _strOrNull(json['deviceType']),
        scannedCount: _int(json['scannedCount']),
        currentPath: _strOrNull(json['currentPath']),
        findingsCount: _int(json['findingsCount']),
        phase: _strOrNull(json['phase']),
        startedAt: _time(json['startedAt']),
        finishedAt: _time(json['finishedAt']),
        error: _strOrNull(json['error']),
      );
}

class NotChecked {
  const NotChecked({required this.id, required this.title, required this.reason});

  final String id;
  final String title;
  final String reason;

  Map<String, dynamic> toJson() => {'id': id, 'title': title, 'reason': reason};

  factory NotChecked.fromJson(Map<String, dynamic> json) => NotChecked(
        id: _str(json['id']),
        title: _str(json['title'], 'Not checked'),
        reason: _str(json['reason']),
      );
}

class ScanCoverage {
  const ScanCoverage({
    required this.roots,
    required this.filesScanned,
    required this.permissionSkipped,
    required this.protectedSkipped,
    required this.truncated,
    required this.stopReason,
  });

  final List<String> roots;
  final int filesScanned;
  final int permissionSkipped;
  final int protectedSkipped;
  final bool truncated;
  final String? stopReason;

  bool get wasCancelled => stopReason == 'cancelled';

  Map<String, dynamic> toJson() => {
        'roots': roots,
        'filesScanned': filesScanned,
        'permissionSkipped': permissionSkipped,
        'protectedSkipped': protectedSkipped,
        'truncated': truncated,
        'stopReason': stopReason,
      };

  factory ScanCoverage.fromJson(Map<String, dynamic> json) => ScanCoverage(
        roots: _strings(json['roots']),
        filesScanned: _int(json['filesScanned']),
        permissionSkipped: _int(json['permissionSkipped']),
        protectedSkipped: _int(json['protectedSkipped']),
        truncated: json['truncated'] == true,
        stopReason: _strOrNull(json['stopReason']),
      );
}

/// One thing a scan found. Nothing is changed until a person approves an action for it.
class DeviceFinding {
  const DeviceFinding({
    required this.id,
    required this.category,
    required this.severity,
    required this.title,
    required this.reason,
    required this.evidence,
    required this.targetPath,
    required this.pid,
    required this.exe,
    required this.sha256,
    required this.runningPids,
    required this.allowedActions,
    required this.steps,
    required this.guide,
    required this.dismissed,
    required this.resolved,
  });

  final String id;

  /// `file`, `process`, `network`, `posture` or `guided`.
  final String category;
  final String severity;
  final String title;
  final String reason;
  final String evidence;
  final String? targetPath;
  final int? pid;
  final String? exe;
  final String? sha256;
  final List<int> runningPids;

  /// Any of `quarantine`, `delete`, `kill_process`, `dismiss`, `uninstall`, `settings_guide`.
  final List<String> allowedActions;
  final List<String> steps;
  final String? guide;
  final bool dismissed;

  /// The action that was applied, or null while the finding is still open.
  final String? resolved;

  bool get isOpen => !dismissed && resolved == null;
  bool get isRunning => runningPids.isNotEmpty;
  bool get isGuided => category == 'guided';

  /// Actions that change the device and need the consent dialog.
  bool get isCleanable =>
      isOpen && allowedActions.any((a) => a == 'quarantine' || a == 'delete' || a == 'kill_process');

  bool allows(String action) => allowedActions.contains(action);

  /// What to show as the exact thing that will change.
  String get target {
    if (targetPath != null && targetPath!.isNotEmpty) return targetPath!;
    if (pid != null) return 'pid $pid ${exe ?? ''}'.trim();
    return title;
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'category': category,
        'severity': severity,
        'title': title,
        'reason': reason,
        'evidence': evidence,
        'steps': steps,
        'guide': guide,
      };

  factory DeviceFinding.fromJson(Map<String, dynamic> json) => DeviceFinding(
        id: _str(json['id']),
        category: _str(json['category'], 'file'),
        severity: _str(json['severity'], 'info').toLowerCase(),
        title: _str(json['title'], 'Finding'),
        reason: _str(json['reason']),
        evidence: _str(json['evidence']),
        targetPath: _strOrNull(json['targetPath']),
        pid: _intOrNull(json['pid']),
        exe: _strOrNull(json['exe']),
        sha256: _strOrNull(json['sha256']),
        runningPids: json['runningPids'] is List
            ? (json['runningPids'] as List).map((item) => _int(item)).toList()
            : <int>[],
        allowedActions: _strings(json['allowedActions']),
        steps: _strings(json['steps']),
        guide: _strOrNull(json['guide']),
        dismissed: json['dismissed'] == true,
        resolved: _strOrNull(json['resolved']),
      );
}

/// A saved scan. History entries carry no findings, only [findingsCount].
class DeviceScanResult {
  const DeviceScanResult({
    required this.id,
    required this.mode,
    required this.deviceType,
    required this.startedAt,
    required this.finishedAt,
    required this.overallStatus,
    required this.score,
    required this.openCount,
    required this.findingsCount,
    required this.findings,
    required this.notChecked,
    required this.coverage,
    required this.cancelled,
    required this.findingsTruncated,
  });

  final String id;
  final String mode;
  final String deviceType;
  final DateTime? startedAt;
  final DateTime? finishedAt;

  /// `safe`, `at_risk`, `critical`, or `unverified` (phones, and scans stopped early).
  final String overallStatus;
  final int? score;
  final int openCount;
  final int findingsCount;
  final List<DeviceFinding> findings;
  final List<NotChecked> notChecked;
  final ScanCoverage coverage;
  final bool cancelled;

  /// The server stored only the first 2000 findings of a very large scan.
  final bool findingsTruncated;

  bool get isSafe => overallStatus == 'safe';
  bool get isUnverified => overallStatus == 'unverified';

  /// Stopped before every check finished, so the verdict covers only part of the device.
  bool get isPartial => cancelled || coverage.wasCancelled;

  List<DeviceFinding> get openFindings => findings.where((f) => f.isOpen).toList();
  List<DeviceFinding> get cleanable => findings.where((f) => f.isCleanable).toList();

  /// The body for `POST /api/mobilescan`. Only what the phone measured is sent: no file paths,
  /// process ids or actions. The server gives the saved scan its own id.
  Map<String, dynamic> toJson() => {
        'id': id,
        'mode': mode,
        'deviceType': deviceType,
        'startedAt': startedAt?.toUtc().toIso8601String(),
        'finishedAt': finishedAt?.toUtc().toIso8601String(),
        'overallStatus': overallStatus,
        'score': score,
        'openCount': openCount,
        'findingsCount': findingsCount,
        'findings': findings.map((f) => f.toJson()).toList(),
        'notChecked': notChecked.map((n) => n.toJson()).toList(),
        'coverage': coverage.toJson(),
        'cancelled': cancelled,
        'findingsTruncated': findingsTruncated,
      };

  factory DeviceScanResult.fromJson(Map<String, dynamic> json) {
    final findings = _objects(json['findings']).map(DeviceFinding.fromJson).toList();

    return DeviceScanResult(
      id: _str(json['scanId'] ?? json['id']),
      mode: _str(json['mode'], 'quick'),
      deviceType: _str(json['deviceType']),
      startedAt: _time(json['startedAt']),
      finishedAt: _time(json['finishedAt']),
      overallStatus: _str(json['overallStatus'], 'unverified'),
      score: _intOrNull(json['score']),
      openCount: _int(json['openCount']),
      findingsCount: _int(json['findingsCount'], findings.length),
      findings: findings,
      notChecked: _objects(json['notChecked']).map(NotChecked.fromJson).toList(),
      coverage: ScanCoverage.fromJson(_obj(json['coverage'])),
      cancelled: json['cancelled'] == true,
      findingsTruncated: json['findingsTruncated'] == true,
    );
  }
}

/// Parses `GET /api/fullscan/history`: newest first, never more than [kMaxScanHistory].
List<DeviceScanResult> parseScanHistory(dynamic payload) {
  final scans = _objects(_obj(payload)['scans']).map(DeviceScanResult.fromJson).toList();

  scans.sort((a, b) {
    final left = a.startedAt?.millisecondsSinceEpoch ?? 0;
    final right = b.startedAt?.millisecondsSinceEpoch ?? 0;
    return right.compareTo(left);
  });

  return scans.length > kMaxScanHistory ? scans.sublist(0, kMaxScanHistory) : scans;
}

/// Result of locking or unlocking a quarantined file (Windows `icacls`; a no-op elsewhere).
class AclResult {
  const AclResult({required this.ok, required this.supported, required this.action, required this.message});

  final bool ok;
  final bool supported;
  final String action;
  final String message;

  /// The permission change was attempted and failed.
  bool get failed => supported && !ok;

  factory AclResult.fromJson(Map<String, dynamic> json) => AclResult(
        ok: json['ok'] == true,
        supported: json['supported'] == true,
        action: _str(json['action']),
        message: _str(json['message']),
      );
}

/// What happened to one finding or quarantined file.
class RemediationOutcome {
  const RemediationOutcome({
    required this.id,
    required this.action,
    required this.target,
    required this.ok,
    required this.code,
    required this.message,
    required this.warning,
    required this.quarantineId,
    required this.restoredTo,
    required this.stopped,
  });

  final String id;
  final String action;
  final String target;
  final bool ok;
  final String? code;
  final String? message;

  /// Set when the change worked but something around it did not, for example the Windows lock.
  final String? warning;
  final String? quarantineId;
  final String? restoredTo;
  final List<int> stopped;

  bool get hasWarning => warning != null && warning!.isNotEmpty;

  factory RemediationOutcome.fromJson(Map<String, dynamic> json) => RemediationOutcome(
        id: _str(json['id']),
        action: _str(json['action']),
        target: _str(json['target']),
        ok: json['ok'] == true,
        code: _strOrNull(json['code']),
        message: _strOrNull(json['message']),
        warning: _strOrNull(json['warning']),
        quarantineId: _strOrNull(json['quarantineId']),
        restoredTo: _strOrNull(json['restoredTo']),
        stopped: json['stopped'] is List ? (json['stopped'] as List).map((p) => _int(p)).toList() : <int>[],
      );
}

class RemediationResponse {
  const RemediationResponse({
    required this.results,
    required this.overallStatus,
    required this.score,
    required this.openCount,
  });

  final List<RemediationOutcome> results;

  /// The current scan's verdict after the change. Null for quarantine-only requests.
  final String? overallStatus;
  final int? score;
  final int? openCount;

  List<RemediationOutcome> get succeeded => results.where((r) => r.ok).toList();
  List<RemediationOutcome> get failures => results.where((r) => !r.ok).toList();
  List<String> get warnings =>
      results.where((r) => r.hasWarning).map((r) => r.warning!).toList();

  bool get allSucceeded => results.isNotEmpty && failures.isEmpty;
  bool get hasWarnings => warnings.isNotEmpty;

  factory RemediationResponse.fromJson(Map<String, dynamic> json) => RemediationResponse(
        results: _objects(json['results']).map(RemediationOutcome.fromJson).toList(),
        overallStatus: _strOrNull(json['overallStatus']),
        score: _intOrNull(json['score']),
        openCount: _intOrNull(json['openCount']),
      );
}

/// A file held in quarantine, from `GET /api/fullscan/quarantine`.
class DeviceQuarantineEntry {
  const DeviceQuarantineEntry({
    required this.id,
    required this.name,
    required this.originalPath,
    required this.sha256,
    required this.severity,
    required this.quarantinedAt,
    required this.acl,
  });

  final String id;
  final String name;
  final String originalPath;
  final String sha256;
  final String severity;
  final DateTime? quarantinedAt;
  final AclResult? acl;

  /// The file is quarantined but its Windows permissions could not be locked.
  bool get aclWarning => acl?.failed ?? false;

  factory DeviceQuarantineEntry.fromJson(Map<String, dynamic> json) => DeviceQuarantineEntry(
        id: _str(json['id']),
        name: _str(json['name'], 'Quarantined file'),
        originalPath: _str(json['originalPath']),
        sha256: _str(json['sha256']),
        severity: _str(json['severity'], 'low'),
        quarantinedAt: _time(json['quarantinedAt']),
        acl: json['acl'] is Map ? AclResult.fromJson(_obj(json['acl'])) : null,
      );
}

/// One server-sent event, before it is turned into a model.
class SseEvent {
  const SseEvent(this.event, this.data);

  final String event;
  final String data;
}
