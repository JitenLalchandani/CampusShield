import 'package:app_settings/app_settings.dart';
import 'dart:async';

import 'package:material_ui/material_ui.dart';

import '../api.dart';
import '../app_state.dart';
import '../fullscan_models.dart';
import '../services/mobile_audit_service.dart';
import '../theme.dart';
import '../widgets/common.dart';

/// Scans this computer for risky files, programs and settings. Nothing is changed
/// until a person approves a specific action for a specific finding.
class DeviceScanScreen extends StatefulWidget {
  const DeviceScanScreen({
    super.key,
    required this.state,
    this.pollInterval = const Duration(seconds: 1),
    this.mobileAudit,
    this.mobilePlatform,
  });

  final AppState state;
  final Duration pollInterval;

  /// Runs the on-device audit on a phone. Defaults to [MobileAuditService].
  final Future<DeviceScanResult> Function()? mobileAudit;

  /// Overrides platform detection (for tests).
  final bool? mobilePlatform;

  @override
  State<DeviceScanScreen> createState() => _DeviceScanScreenState();
}

class _DeviceScanScreenState extends State<DeviceScanScreen> {
  FullScanProgress? _progress;
  StreamSubscription<FullScanProgress>? _sub;
  List<DeviceScanResult> _history = [];
  DeviceScanResult? _result;
  String? _error;
  bool _loadingHistory = true;
  bool _loadingResult = false;
  bool _starting = false;
  bool _cancelling = false;
  String? _busyFinding;
  List<RemediationOutcome> _outcomes = [];
  String _mode = 'quick';
  bool _syncing = false;
  String? _syncNotice;

  ApiClient get _api => widget.state.api;

  @override
  void initState() {
    super.initState();
    _boot();
  }

  @override
  void dispose() {
    _sub?.cancel();
    super.dispose();
  }

  Future<void> _boot() async {
    try {
      final current = await _api.deviceScanProgress();
      if (!mounted) return;
      setState(() => _progress = current);
      if (current.isRunning) _watch();
    } on ApiException catch (error) {
      if (mounted) setState(() => _error = error.message);
    }
    await _loadHistory(openLatest: true);
  }

  void _watch() {
    _sub?.cancel();
    _sub = _api.watchDeviceScan(pollInterval: widget.pollInterval).listen(
      (update) {
        if (!mounted) return;
        setState(() => _progress = update);
        if (update.isTerminal) _finished(update);
      },
      onError: (Object error) {
        if (!mounted) return;
        setState(() => _error = error is ApiException ? error.message : 'Lost the live progress connection.');
      },
    );
  }

  Future<void> _finished(FullScanProgress update) async {
    setState(() => _cancelling = false);
    if (update.isFailed) {
      setState(() => _error = update.error ?? 'The scan failed.');
    }
    await _loadHistory(openLatest: false);
    if (update.id != null && !update.isFailed) await _openScan(update.id!);
  }

  Future<void> _loadHistory({required bool openLatest}) async {
    try {
      final scans = await _api.deviceScanHistory();
      if (!mounted) return;
      setState(() {
        _history = scans;
        _loadingHistory = false;
      });
      if (openLatest && scans.isNotEmpty && _result == null) await _openScan(scans.first.id);
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() {
        _loadingHistory = false;
        _error = error.message;
      });
    }
  }

  Future<void> _openScan(String id) async {
    setState(() {
      _loadingResult = true;
      _outcomes = [];
    });
    try {
      final result = await _api.deviceScanResult(id: id);
      if (!mounted) return;
      setState(() => _result = result);
    } on ApiException catch (error) {
      if (mounted) setState(() => _error = error.message);
    } finally {
      if (mounted) setState(() => _loadingResult = false);
    }
  }

  Future<void> _start() async {
    setState(() {
      _starting = true;
      _error = null;
      _outcomes = [];
    });
    if (widget.mobilePlatform ?? MobileAuditService.isMobilePlatform) {
      try {
        final result = await (widget.mobileAudit ?? MobileAuditService().runAudit)();
        if (!mounted) return;
        setState(() {
          _result = result;
          _progress = null;
          _syncNotice = null;
        });
        await _syncMobile(result);
      } catch (error) {
        if (mounted) setState(() => _error = error.toString());
      } finally {
        if (mounted) setState(() => _starting = false);
      }
      return;
    }
    try {
      final started = await _api.startDeviceScan(mode: _mode);
      if (!mounted) return;
      setState(() => _progress = started);
      _watch();
    } on ApiException catch (error) {
      if (mounted) setState(() => _error = error.message);
    } finally {
      if (mounted) setState(() => _starting = false);
    }
  }

  /// Saves a phone's own scan on the server so it shows up in history on every device. The scan
  /// stays on screen either way; a failed sync only adds a notice.
  Future<void> _syncMobile(DeviceScanResult local) async {
    if (mounted) setState(() => _syncing = true);
    try {
      final saved = await _api.submitMobileScan(local);
      if (!mounted) return;
      setState(() {
        _result = saved;
        _syncNotice = null;
      });
      await _loadHistory(openLatest: false);
    } on ApiException catch (error) {
      if (!mounted) return;
      setState(() => _syncNotice = _syncMessage(error));
    } finally {
      if (mounted) setState(() => _syncing = false);
    }
  }

  String _syncMessage(ApiException error) {
    if (error.status == 0) {
      return 'The server could not be reached, so this scan is saved on this phone only and is not in your scan history.';
    }
    if (error.status == 401 || error.status == 403) {
      return 'This scan is shown here but was not saved to the server: ${error.message}';
    }
    return 'This scan is shown here but the server did not save it: ${error.message}';
  }

  Future<void> _cancel() async {
    setState(() => _cancelling = true);
    try {
      await _api.cancelDeviceScan();
    } on ApiException catch (error) {
      if (mounted) {
        setState(() {
          _cancelling = false;
          _error = error.message;
        });
      }
    }
  }

  Future<void> _act(DeviceFinding finding, String action) async {
    final decision = await showDialog<_Consent>(
      context: context,
      builder: (_) => _ConsentDialog(finding: finding, action: action),
    );
    if (decision == null || !mounted) return;

    setState(() {
      _busyFinding = finding.id;
      _error = null;
    });
    try {
      final response = await _api.remediate(
        findingIds: [finding.id],
        action: action,
        confirmed: true,
        terminateRunning: decision.terminateRunning,
      );
      if (!mounted) return;
      if (_result != null) await _openScan(_result!.id);
      if (!mounted) return;
      setState(() => _outcomes = response.results);
    } on ApiException catch (error) {
      if (mounted) setState(() => _error = error.message);
    } finally {
      if (mounted) setState(() => _busyFinding = null);
    }
  }

  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 720;
    final running = _progress?.isRunning ?? false;

    return ListView(
      padding: EdgeInsets.all(wide ? 26 : 16),
      children: [
        PageHeader(
          eyebrow: 'This computer',
          title: 'Device scan',
          subtitle:
              'Checks files, running programs and security settings on this computer. Nothing is changed until you approve it.',
          actions: [
            if (running)
              BusyButton(
                label: _cancelling ? 'Stopping…' : 'Cancel scan',
                busy: _cancelling,
                icon: Icons.stop_circle_outlined,
                filled: false,
                onPressed: _cancel,
              )
            else
              BusyButton(
                label: _mode == 'full' ? 'Start full scan' : 'Start quick scan',
                busy: _starting,
                icon: Icons.radar_rounded,
                onPressed: _start,
              ),
          ],
        ),
        const SizedBox(height: 16),
        if (!running)
          Align(
            alignment: Alignment.centerLeft,
            child: SegmentedButton<String>(
              segments: const [
                ButtonSegment(value: 'quick', label: Text('Quick')),
                ButtonSegment(value: 'full', label: Text('Full')),
              ],
              selected: {_mode},
              onSelectionChanged: (value) => setState(() => _mode = value.first),
            ),
          ),
        const SizedBox(height: 16),
        if (_error != null) ...[
          ErrorBanner(message: _error!, onRetry: () => setState(() => _error = null)),
          const SizedBox(height: 16),
        ],
        if (_syncNotice != null && _result != null) ...[
          InfoNote(text: _syncNotice!, icon: Icons.cloud_off_outlined, tone: CsColors.amber),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              onPressed: _syncing ? null : () => _syncMobile(_result!),
              icon: const Icon(Icons.sync_rounded, size: 17),
              label: Text(_syncing ? 'Saving…' : 'Try saving again'),
            ),
          ),
          const SizedBox(height: 8),
        ],
        ..._outcomeBanners(),
        if (_progress != null && !_progress!.isIdle) ...[
          _ProgressCard(progress: _progress!, stopping: _cancelling),
          const SizedBox(height: 16),
        ],
        if (_loadingResult)
          const LoadingBlock(label: 'Loading scan…')
        else if (_result != null)
          _ResultCard(result: _result!, busyFinding: _busyFinding, onAct: _act)
        else if (!_loadingHistory && !running)
          const CsCard(
            child: EmptyState(
              icon: Icons.radar_rounded,
              title: 'No device scan yet',
              body: 'Start a quick scan to check this computer. Results are saved so you can come back to them.',
            ),
          ),
        const SizedBox(height: 16),
        _HistoryCard(
          scans: _history,
          loading: _loadingHistory,
          selectedId: _result?.id,
          onOpen: _openScan,
        ),
      ],
    );
  }

  List<Widget> _outcomeBanners() {
    final banners = <Widget>[];
    for (final outcome in _outcomes) {
      if (!outcome.ok) {
        banners.add(ErrorBanner(message: outcome.message ?? 'The action could not be completed.'));
        banners.add(const SizedBox(height: 12));
      } else if (outcome.hasWarning) {
        banners.add(InfoNote(
          text: outcome.warning!,
          icon: Icons.warning_amber_rounded,
          tone: CsColors.amber,
        ));
        banners.add(const SizedBox(height: 12));
      }
    }
    final done = _outcomes.where((o) => o.ok).length;
    if (done > 0) {
      banners.add(InfoNote(
        text: done == 1 ? 'Action completed.' : '$done actions completed.',
        icon: Icons.check_circle_outline_rounded,
        tone: CsColors.green,
      ));
      banners.add(const SizedBox(height: 12));
    }
    return banners;
  }
}

class _Consent {
  const _Consent({required this.terminateRunning});

  final bool terminateRunning;
}

class _ConsentDialog extends StatefulWidget {
  const _ConsentDialog({required this.finding, required this.action});

  final DeviceFinding finding;
  final String action;

  @override
  State<_ConsentDialog> createState() => _ConsentDialogState();
}

class _ConsentDialogState extends State<_ConsentDialog> {
  bool _stop = false;

  @override
  Widget build(BuildContext context) {
    final finding = widget.finding;
    final label = _actionLabel(widget.action);

    return AlertDialog(
      backgroundColor: CsColors.card,
      title: Text('$label this item?'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(finding.title, style: const TextStyle(fontWeight: FontWeight.w700)),
          const SizedBox(height: 6),
          SelectableText(finding.target, style: const TextStyle(color: CsColors.muted, fontSize: 12.5)),
          const SizedBox(height: 10),
          Text(_actionHint(widget.action), style: const TextStyle(color: CsColors.muted, fontSize: 12.5)),
          if (finding.isRunning && (widget.action == 'quarantine' || widget.action == 'delete'))
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              value: _stop,
              onChanged: (value) => setState(() => _stop = value ?? false),
              title: const Text('Also stop the running program', style: TextStyle(fontSize: 13)),
            ),
        ],
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Keep as is')),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_Consent(terminateRunning: _stop)),
          child: Text(label),
        ),
      ],
    );
  }
}

String _actionLabel(String action) {
  switch (action) {
    case 'quarantine':
      return 'Quarantine';
    case 'delete':
      return 'Delete';
    case 'kill_process':
      return 'Stop program';
    case 'dismiss':
      return 'Dismiss';
    default:
      return action;
  }
}

String _actionHint(String action) {
  switch (action) {
    case 'quarantine':
      return 'The file is moved to a locked folder. You can restore it later.';
    case 'delete':
      return 'The file is removed permanently.';
    case 'kill_process':
      return 'The program is stopped. Unsaved work in it is lost.';
    default:
      return 'The finding is hidden from this scan. Nothing on the computer changes.';
  }
}

String _when(DateTime? time) {
  if (time == null) return 'Unknown time';
  String two(int n) => n.toString().padLeft(2, '0');
  return '${time.year}-${two(time.month)}-${two(time.day)} ${two(time.hour)}:${two(time.minute)}';
}

Color _verdictColor(String status) {
  switch (status) {
    case 'safe':
      return CsColors.green;
    case 'at_risk':
      return CsColors.amber;
    case 'critical':
      return CsColors.red;
    default:
      return CsColors.muted;
  }
}

String _verdictLabel(String status) {
  switch (status) {
    case 'safe':
      return 'Safe';
    case 'at_risk':
      return 'At risk';
    case 'critical':
      return 'Critical';
    default:
      return 'Not verified';
  }
}

class _ProgressCard extends StatelessWidget {
  const _ProgressCard({required this.progress, required this.stopping});

  final FullScanProgress progress;
  final bool stopping;

  @override
  Widget build(BuildContext context) {
    final label = progress.isRunning
        ? (stopping || progress.isStopping ? 'Stopping' : 'Scanning')
        : progress.isCancelled
            ? 'Cancelled'
            : progress.isFailed
                ? 'Failed'
                : 'Complete';
    final color = progress.isRunning
        ? CsColors.primary
        : progress.isFailed
            ? CsColors.red
            : progress.isCancelled
                ? CsColors.amber
                : CsColors.green;

    return CsCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionTitle(title: 'Scan progress', trailing: Pill(label: label, color: color)),
          const SizedBox(height: 14),
          if (progress.isRunning) const LinearProgressIndicator(color: CsColors.primary),
          const SizedBox(height: 12),
          KeyValueRow(label: 'Files checked', value: '${progress.scannedCount}'),
          KeyValueRow(label: 'Findings so far', value: '${progress.findingsCount}'),
          if (progress.phase != null && progress.isRunning) KeyValueRow(label: 'Step', value: progress.phase!),
          if (progress.currentPath != null && progress.isRunning)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                progress.currentPath!,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(color: CsColors.faint, fontSize: 11.5),
              ),
            ),
        ],
      ),
    );
  }
}

class _ResultCard extends StatelessWidget {
  const _ResultCard({required this.result, required this.busyFinding, required this.onAct});

  final DeviceScanResult result;
  final String? busyFinding;
  final Future<void> Function(DeviceFinding, String) onAct;

  @override
  Widget build(BuildContext context) {
    final color = _verdictColor(result.overallStatus);

    return CsCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionTitle(
            title: 'Scan result',
            caption: '${result.mode == 'full' ? 'Full' : 'Quick'} scan · ${_when(result.finishedAt ?? result.startedAt)}',
            trailing: Pill(label: _verdictLabel(result.overallStatus), color: color),
          ),
          const SizedBox(height: 14),
          KeyValueRow(label: 'Score', value: result.score == null ? 'Not scored' : '${result.score}'),
          KeyValueRow(label: 'Open findings', value: '${result.openCount}'),
          if (result.isPartial) ...[
            const SizedBox(height: 10),
            const InfoNote(
              text: 'This scan was stopped early. Only the files checked so far are covered, so it cannot say the computer is safe.',
              icon: Icons.warning_amber_rounded,
              tone: CsColors.amber,
            ),
          ],
          if (result.findingsTruncated) ...[
            const SizedBox(height: 10),
            const InfoNote(text: 'Only the first 2000 findings were saved for this scan.'),
          ],
          if (result.notChecked.isNotEmpty) ...[
            const SizedBox(height: 14),
            const Text('Not checked', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 13)),
            const SizedBox(height: 6),
            ...result.notChecked.map((item) => Padding(
                  padding: const EdgeInsets.only(bottom: 4),
                  child: Text('${item.title}: ${item.reason}',
                      style: const TextStyle(color: CsColors.muted, fontSize: 12.5)),
                )),
          ],
          const SizedBox(height: 14),
          const Divider(),
          if (result.findings.isEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Text(
                result.isPartial ? 'No findings in the files checked.' : 'No findings.',
                style: const TextStyle(color: CsColors.muted, fontSize: 13),
              ),
            )
          else
            ...result.findings.map((finding) => _FindingTile(
                  finding: finding,
                  busy: busyFinding == finding.id,
                isMobile: result.deviceType == 'android' || result.deviceType == 'ios',
                  onAct: (action) => onAct(finding, action),
                )),
        ],
      ),
    );
  }
}

class _FindingTile extends StatelessWidget {
  const _FindingTile({
    required this.finding,
    required this.busy,
    required this.onAct,
    this.isMobile = false,
  });

  final DeviceFinding finding;
  final bool busy;
  final void Function(String action) onAct;
  final bool isMobile;

  @override
  Widget build(BuildContext context) {
    final actions = finding.allowedActions
        .where((a) => a == 'quarantine' || a == 'delete' || a == 'kill_process' || a == 'dismiss')
        .toList();

    return Padding(
      padding: const EdgeInsets.only(top: 14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(finding.title, style: const TextStyle(fontWeight: FontWeight.w700)),
              Pill(label: finding.severity, color: severityColor(finding.severity)),
              if (finding.dismissed) const Pill(label: 'dismissed', color: CsColors.muted),
              if (finding.resolved != null) Pill(label: finding.resolved!, color: CsColors.green),
            ],
          ),
          const SizedBox(height: 4),
          Text(finding.reason, style: const TextStyle(color: CsColors.muted, fontSize: 13, height: 1.35)),
          if (finding.targetPath != null)
            Text(finding.targetPath!, style: const TextStyle(color: CsColors.faint, fontSize: 11.5)),
          if (finding.isGuided && finding.steps.isNotEmpty)
            ...finding.steps.map((s) => Text('• $s', style: const TextStyle(color: CsColors.muted, fontSize: 12.5))),
          if (finding.isOpen && (actions.isNotEmpty || isMobile)) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                ...actions.map((action) => BusyButton(
                      label: _actionLabel(action),
                      busy: busy,
                      filled: action == 'quarantine',
                      onPressed: () => onAct(action),
                    )),
                if (isMobile)
                  BusyButton(
                    label: 'Open Security Settings',
                    busy: false,
                    filled: true,
                    onPressed: () => AppSettings.openAppSettings(
                      type: AppSettingsType.security,
                    ),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _HistoryCard extends StatelessWidget {
  const _HistoryCard({
    required this.scans,
    required this.loading,
    required this.selectedId,
    required this.onOpen,
  });

  final List<DeviceScanResult> scans;
  final bool loading;
  final String? selectedId;
  final Future<void> Function(String id) onOpen;

  @override
  Widget build(BuildContext context) {
    return CsCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionTitle(
            title: 'Scan history',
            caption: 'The newest $kMaxScanHistory scans are kept, even after a restart.',
            trailing: Text('${scans.length} saved', style: const TextStyle(color: CsColors.muted, fontSize: 12)),
          ),
          const SizedBox(height: 8),
          if (loading)
            const LoadingBlock(label: 'Loading history…')
          else if (scans.isEmpty)
            const Padding(
              padding: EdgeInsets.only(top: 8),
              child: Text('No saved scans yet.', style: TextStyle(color: CsColors.muted, fontSize: 13)),
            )
          else
            ...scans.map((scan) => ListTile(
                  key: ValueKey('history-${scan.id}'),
                  contentPadding: EdgeInsets.zero,
                  selected: scan.id == selectedId,
                  selectedColor: CsColors.primary,
                  onTap: () => onOpen(scan.id),
                  title: Text('${scan.mode == 'full' ? 'Full' : 'Quick'} scan · ${_when(scan.finishedAt ?? scan.startedAt)}'),
                  subtitle: Text(
                    '${scan.findingsCount} finding${scan.findingsCount == 1 ? '' : 's'}${scan.isPartial ? ' · stopped early' : ''}',
                    style: const TextStyle(fontSize: 12),
                  ),
                  trailing: Pill(label: _verdictLabel(scan.overallStatus), color: _verdictColor(scan.overallStatus)),
                )),
        ],
      ),
    );
  }
}
