import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:url_launcher/url_launcher.dart';

import '../services/link_inspector_service.dart';
import '../theme.dart';
import '../widgets/common.dart';

typedef LinkLauncher = Future<bool> Function(Uri uri);
typedef CameraBuilder = Widget Function(BuildContext context, void Function(String raw) onCode);

Future<bool> _launchExternally(Uri uri) => launchUrl(uri, mode: LaunchMode.externalApplication);

bool get _phoneCamera =>
    !kIsWeb && (defaultTargetPlatform == TargetPlatform.android || defaultTargetPlatform == TargetPlatform.iOS);

/// Checks a link from a QR code or a pasted address before anyone opens it. The page is never
/// loaded by CampusShield; only the site address is sent to the server.
class QrScannerScreen extends StatefulWidget {
  const QrScannerScreen({
    super.key,
    required this.service,
    this.active = true,
    this.launcher = _launchExternally,
    this.cameraBuilder,
    this.cameraSupported,
  });

  final LinkInspectorService service;

  /// False while another tab is showing; the camera is switched off then.
  final bool active;
  final LinkLauncher launcher;
  final CameraBuilder? cameraBuilder;
  final bool? cameraSupported;

  @override
  State<QrScannerScreen> createState() => _QrScannerScreenState();
}

class _QrScannerScreenState extends State<QrScannerScreen> {
  final _input = TextEditingController();
  LinkInspection? _result;
  String? _error;
  bool _busy = false;
  bool _cameraOn = false;
  bool _reviewed = false;

  bool get _canScan => widget.cameraSupported ?? _phoneCamera;

  @override
  void didUpdateWidget(QrScannerScreen old) {
    super.didUpdateWidget(old);
    if (!widget.active && _cameraOn) setState(() => _cameraOn = false);
  }

  @override
  void dispose() {
    _input.dispose();
    super.dispose();
  }

  Future<void> _inspect(String raw) async {
    setState(() {
      _busy = true;
      _error = null;
      _result = null;
      _reviewed = false;
      _cameraOn = false;
    });
    try {
      final result = await widget.service.inspect(raw);
      if (mounted) setState(() => _result = result);
    } on LinkInputException catch (error) {
      if (mounted) setState(() => _error = error.message);
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _open(LinkInspection result) async {
    if (result.needsConfirmation) {
      final go = await showDialog<bool>(
        context: context,
        builder: (_) => AlertDialog(
          backgroundColor: CsColors.card,
          title: Text(result.verdict == LinkVerdict.blocked ? 'Open a blocked link?' : 'Open a flagged link?'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(result.host.isEmpty ? result.link : result.host, style: const TextStyle(fontWeight: FontWeight.w700)),
              const SizedBox(height: 8),
              const Text(
                'This link showed warning signs. Do not enter passwords or payment details on it.',
                style: TextStyle(color: CsColors.muted, fontSize: 13),
              ),
            ],
          ),
          actions: [
            TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Don\'t open')),
            FilledButton(onPressed: () => Navigator.of(context).pop(true), child: const Text('Open anyway')),
          ],
        ),
      );
      if (go != true || !mounted) return;
    }

    final opened = await widget.launcher(Uri.parse(result.link));
    if (!opened && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('No app could open this link.')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 720;
    final result = _result;

    return ListView(
      padding: EdgeInsets.all(wide ? 26 : 16),
      children: [
        const PageHeader(
          eyebrow: 'Links and QR codes',
          title: 'Check a link',
          subtitle: 'Scan a QR code or paste a link. CampusShield reads the address only and never opens the page.',
        ),
        const SizedBox(height: 20),
        CsCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (_canScan) ...[
                if (_cameraOn && widget.active)
                  ClipRRect(
                    borderRadius: BorderRadius.circular(14),
                    child: SizedBox(
                      height: 260,
                      child: (widget.cameraBuilder ?? _defaultCamera)(context, _inspect),
                    ),
                  ),
                if (_cameraOn && widget.active) const SizedBox(height: 12),
                BusyButton(
                  label: _cameraOn ? 'Stop camera' : 'Scan QR code',
                  icon: _cameraOn ? Icons.videocam_off_outlined : Icons.qr_code_scanner_rounded,
                  filled: !_cameraOn,
                  onPressed: () => setState(() => _cameraOn = !_cameraOn),
                ),
                const SizedBox(height: 16),
              ] else
                const Padding(
                  padding: EdgeInsets.only(bottom: 14),
                  child: InfoNote(text: 'The camera scanner is available in the phone app. Paste a link here instead.'),
                ),
              TextField(
                controller: _input,
                keyboardType: TextInputType.url,
                autocorrect: false,
                textInputAction: TextInputAction.go,
                onSubmitted: _busy ? null : _inspect,
                decoration: const InputDecoration(
                  labelText: 'Paste URL',
                  hintText: 'https://example.com',
                ),
              ),
              const SizedBox(height: 12),
              BusyButton(
                label: 'Check link',
                busy: _busy,
                icon: Icons.fact_check_outlined,
                filled: !_canScan,
                onPressed: () => _inspect(_input.text),
              ),
            ],
          ),
        ),
        const SizedBox(height: 16),
        if (_error != null) ...[
          InfoNote(text: _error!, icon: Icons.help_outline_rounded, tone: CsColors.amber),
          const SizedBox(height: 16),
        ],
        if (result != null) _VerdictCard(
          result: result,
          reviewed: _reviewed,
          onReviewed: (value) => setState(() => _reviewed = value),
          onOpen: () => _open(result),
        ),
      ],
    );
  }

  Widget _defaultCamera(BuildContext context, void Function(String) onCode) =>
      _CameraView(onCode: onCode);
}

class _CameraView extends StatefulWidget {
  const _CameraView({required this.onCode});

  final void Function(String raw) onCode;

  @override
  State<_CameraView> createState() => _CameraViewState();
}

class _CameraViewState extends State<_CameraView> {
  final _controller = MobileScannerController(
    formats: const [BarcodeFormat.qrCode],
    detectionSpeed: DetectionSpeed.noDuplicates,
  );
  bool _handled = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MobileScanner(
      controller: _controller,
      onDetect: (capture) {
        if (_handled) return;
        for (final code in capture.barcodes) {
          final value = code.rawValue;
          if (value != null && value.isNotEmpty) {
            _handled = true;
            widget.onCode(value);
            return;
          }
        }
      },
      errorBuilder: (context, error, child) => const Center(
        child: Padding(
          padding: EdgeInsets.all(16),
          child: Text(
            'The camera could not start. Allow camera access in your phone settings, or paste the link instead.',
            textAlign: TextAlign.center,
            style: TextStyle(color: CsColors.muted),
          ),
        ),
      ),
    );
  }
}

Color _verdictColor(LinkVerdict verdict) {
  switch (verdict) {
    case LinkVerdict.safe:
      return CsColors.green;
    case LinkVerdict.suspicious:
      return CsColors.amber;
    case LinkVerdict.blocked:
      return CsColors.red;
  }
}

class _VerdictCard extends StatelessWidget {
  const _VerdictCard({
    required this.result,
    required this.reviewed,
    required this.onReviewed,
    required this.onOpen,
  });

  final LinkInspection result;
  final bool reviewed;
  final ValueChanged<bool> onReviewed;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final color = _verdictColor(result.verdict);
    final title = {
      LinkVerdict.safe: 'Safe: no warning signs',
      LinkVerdict.suspicious: 'Suspicious',
      LinkVerdict.blocked: 'Phishing risk: blocked',
    }[result.verdict]!;
    final icon = {
      LinkVerdict.safe: Icons.verified_outlined,
      LinkVerdict.suspicious: Icons.warning_amber_rounded,
      LinkVerdict.blocked: Icons.gpp_bad_outlined,
    }[result.verdict]!;

    return CsCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(icon, color: color, size: 30),
              const SizedBox(width: 12),
              Expanded(child: Text(title, style: TextStyle(color: color, fontSize: 20, fontWeight: FontWeight.w800))),
            ],
          ),
          const SizedBox(height: 10),
          if (result.host.isNotEmpty) KeyValueRow(label: 'Site', value: result.host),
          KeyValueRow(label: 'Risk score', value: '${result.score} of 100'),
          if (result.listKind != null)
            KeyValueRow(label: 'Matched', value: '${_listName(result.listKind!)}: ${result.listEntry}'),
          const SizedBox(height: 10),
          if (result.signals.isEmpty && result.listKind == null)
            const Text('No warning signs were found in the address itself.',
                style: TextStyle(color: CsColors.muted, fontSize: 13))
          else
            ...result.signals.map((signal) => Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Icon(Icons.circle, size: 7, color: color),
                      const SizedBox(width: 8),
                      Expanded(child: Text(signal.detail, style: const TextStyle(fontSize: 13, height: 1.35))),
                    ],
                  ),
                )),
          const SizedBox(height: 10),
          if (result.isOnline)
            InfoNote(
              text: 'Checked by your CampusShield server. Only the site address was sent; the path and anything after it stayed on this device.',
              icon: Icons.cloud_done_outlined,
              tone: CsColors.primary,
            )
          else
            InfoNote(
              text: 'Checked on this device only. ${result.fallbackReason ?? ''}'.trim(),
              icon: Icons.cloud_off_outlined,
              tone: CsColors.amber,
            ),
          const SizedBox(height: 12),
          const Text('Not checked', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 13)),
          const SizedBox(height: 4),
          ...result.notChecked.map((line) => Padding(
                padding: const EdgeInsets.only(bottom: 3),
                child: Text(line, style: const TextStyle(color: CsColors.muted, fontSize: 12.5)),
              )),
          const SizedBox(height: 8),
          const Divider(),
          if (result.openable) ...[
            CheckboxListTile(
              contentPadding: EdgeInsets.zero,
              controlAffinity: ListTileControlAffinity.leading,
              value: reviewed,
              onChanged: (value) => onReviewed(value ?? false),
              title: const Text('I have read this result', style: TextStyle(fontSize: 13.5)),
            ),
            Align(
              alignment: Alignment.centerLeft,
              child: BusyButton(
                label: 'Open in browser',
                icon: Icons.open_in_new_rounded,
                filled: !result.needsConfirmation,
                onPressed: reviewed ? onOpen : null,
              ),
            ),
          ] else
            const Padding(
              padding: EdgeInsets.only(top: 8),
              child: Text('This is not a web address, so it cannot be opened from here.',
                  style: TextStyle(color: CsColors.muted, fontSize: 13)),
            ),
        ],
      ),
    );
  }
}

String _listName(String kind) {
  switch (kind) {
    case 'allowlist':
      return 'Your allow list';
    case 'blocklist':
      return 'Your block list';
    default:
      return 'Phishing feed';
  }
}
