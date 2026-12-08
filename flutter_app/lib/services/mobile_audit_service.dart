import 'dart:io';

import 'package:device_info_plus/device_info_plus.dart';
import 'package:flutter/foundation.dart';
import 'package:local_auth/local_auth.dart';
import 'package:safe_device/safe_device.dart';

import '../fullscan_models.dart';

/// Runs real, sandbox-safe on-device security checks on Android and iOS.
class MobileAuditService {
  MobileAuditService({
    LocalAuthentication? localAuth,
    DeviceInfoPlugin? deviceInfo,
  })  : _localAuth = localAuth ?? LocalAuthentication(),
        _deviceInfo = deviceInfo ?? DeviceInfoPlugin();

  final LocalAuthentication _localAuth;
  final DeviceInfoPlugin _deviceInfo;

  static bool get isMobilePlatform =>
      !kIsWeb && (Platform.isAndroid || Platform.isIOS);

  Future<DeviceScanResult> runAudit() async {
    final startedAt = DateTime.now().toUtc();
    final findings = <DeviceFinding>[];
    final notChecked = <NotChecked>[];
    var checksCompleted = 0;

    // 1. Root / Jailbreak Check
    try {
      final isJailBroken = await SafeDevice.isJailBroken;
      checksCompleted++;
      if (isJailBroken) {
        findings.add(
          const DeviceFinding(
            id: 'mobile-root-jailbreak',
            category: 'system',
            severity: 'critical',
            title: 'Device appears rooted or jailbroken',
            reason:
                'OS integrity protections are bypassed, allowing malicious apps to read private app data.',
            evidence: 'SafeDevice.isJailBroken == true',
            targetPath: null,
            pid: null,
            exe: null,
            sha256: null,
            runningPids: <int>[],
            allowedActions: <String>[],
            steps: <String>[
              'Avoid logging into sensitive campus or banking accounts on a rooted/jailbroken device.',
              'Restore factory firmware to re-enable OS sandboxing and verified boot.',
            ],
            guide: 'Restore official OS firmware to re-enable device integrity.',
            dismissed: false,
            resolved: null,
          ),
        );
      }
    } catch (_) {
      notChecked.add(
        const NotChecked(
          id: 'mobile-root-check',
          title: 'Root / jailbreak check',
          reason: 'Platform integrity check unavailable on this device.',
        ),
      );
    }

    // 2. Developer Mode / USB Debugging (Android)
    if (!kIsWeb && Platform.isAndroid) {
      try {
        final devMode = await SafeDevice.isDevelopmentModeEnable;
        checksCompleted++;
        if (devMode) {
          findings.add(
            const DeviceFinding(
              id: 'mobile-dev-mode',
              category: 'settings',
              severity: 'medium',
              title: 'Android Developer Options / USB Debugging enabled',
              reason:
                  'ADB debugging allows connected computers to inspect app data and install unverified packages.',
              evidence: 'Settings.Global.DEVELOPMENT_SETTINGS_ENABLED == 1',
              targetPath: null,
              pid: null,
              exe: null,
              sha256: null,
              runningPids: <int>[],
              allowedActions: <String>[],
              steps: <String>[
                'Open Android Settings > System > Developer options.',
                'Turn off USB debugging and Developer options when not actively developing.',
              ],
              guide: 'Disable Developer Options in Android System Settings.',
              dismissed: false,
              resolved: null,
            ),
          );
        }
      } catch (_) {
        notChecked.add(
          const NotChecked(
            id: 'mobile-dev-mode-check',
            title: 'Developer options check',
            reason: 'Could not read Android developer settings.',
          ),
        );
      }
    }

    // 3. Screen Lock & Biometric Posture
    try {
      final supported = await _localAuth.isDeviceSupported();
      final biometrics = await _localAuth.getAvailableBiometrics();
      checksCompleted++;
      if (!supported) {
        findings.add(
          const DeviceFinding(
            id: 'mobile-no-screen-lock',
            category: 'settings',
            severity: 'high',
            title: 'No device PIN, passcode, or biometric lock detected',
            reason:
                'Anyone with physical access to this phone can immediately unlock it and access accounts.',
            evidence: 'LocalAuthentication.isDeviceSupported == false',
            targetPath: null,
            pid: null,
            exe: null,
            sha256: null,
            runningPids: <int>[],
            allowedActions: <String>[],
            steps: <String>[
              'Open Device Settings > Security (or Face ID & Passcode).',
              'Set a strong PIN/passcode and enroll fingerprint or face unlock.',
            ],
            guide: 'Configure a screen lock PIN/passcode in Device Settings.',
            dismissed: false,
            resolved: null,
          ),
        );
      } else if (biometrics.isEmpty) {
        findings.add(
          const DeviceFinding(
            id: 'mobile-no-biometrics',
            category: 'settings',
            severity: 'low',
            title: 'Biometric unlock not enrolled',
            reason:
                'Enrolling fingerprint or face unlock reduces shoulder-surfing exposure when unlocking in public.',
            evidence: 'No enrolled biometrics reported',
            targetPath: null,
            pid: null,
            exe: null,
            sha256: null,
            runningPids: <int>[],
            allowedActions: <String>[],
            steps: <String>[
              'Open Device Settings > Security / Biometrics.',
              'Enroll Face ID or Fingerprint alongside your passcode.',
            ],
            guide: 'Enroll biometrics in Device Settings for safer public unlocks.',
            dismissed: false,
            resolved: null,
          ),
        );
      }
    } catch (_) {
      notChecked.add(
        const NotChecked(
          id: 'mobile-lock-check',
          title: 'Screen lock & biometric check',
          reason: 'Could not query device authentication capabilities.',
        ),
      );
    }

    // 4. OS Version & Security Patch Level
    try {
      if (!kIsWeb && Platform.isAndroid) {
        final info = await _deviceInfo.androidInfo;
        checksCompleted++;
        if (info.version.sdkInt < 33) {
          findings.add(
            DeviceFinding(
              id: 'mobile-outdated-android',
              category: 'system',
              severity: info.version.sdkInt < 31 ? 'high' : 'medium',
              title: 'Outdated Android OS version (Android ${info.version.release})',
              reason:
                  'Older Android versions no longer receive monthly kernel and system security patches.',
              evidence:
                  'SDK ${info.version.sdkInt}, security patch ${info.version.securityPatch ?? 'unknown'}',
              targetPath: null,
              pid: null,
              exe: null,
              sha256: null,
              runningPids: const <int>[],
              allowedActions: const <String>[],
              steps: const <String>[
                'Open Settings > System > System update.',
                'Install any available Android OS and Google Play system updates.',
              ],
              guide: 'Update Android OS in System Settings.',
              dismissed: false,
              resolved: null,
            ),
          );
        }
      } else if (!kIsWeb && Platform.isIOS) {
        final info = await _deviceInfo.iosInfo;
        checksCompleted++;
        final major = int.tryParse(info.systemVersion.split('.').first) ?? 17;
        if (major < 17) {
          findings.add(
            DeviceFinding(
              id: 'mobile-outdated-ios',
              category: 'system',
              severity: 'medium',
              title: 'Outdated iOS version (iOS ${info.systemVersion})',
              reason:
                  'Older iOS releases may lack patches for active WebKit and kernel vulnerabilities.',
              evidence: '${info.utsname.machine} running iOS ${info.systemVersion}',
              targetPath: null,
              pid: null,
              exe: null,
              sha256: null,
              runningPids: const <int>[],
              allowedActions: const <String>[],
              steps: const <String>[
                'Open Settings > General > Software Update.',
                'Install the latest available iOS security update.',
              ],
              guide: 'Update iOS in Settings > General > Software Update.',
              dismissed: false,
              resolved: null,
            ),
          );
        }
      }
    } catch (_) {
      notChecked.add(
        const NotChecked(
          id: 'mobile-os-check',
          title: 'OS version & patch check',
          reason: 'Could not read OS version details.',
        ),
      );
    }

    // Mobile sandboxing transparency
    notChecked.add(
      const NotChecked(
        id: 'mobile-sandbox-fs',
        title: 'Full filesystem & background process scan',
        reason:
            'Mobile OS sandboxing blocks apps from scanning other apps or system files; run CampusShield on macOS/Windows for deep filesystem checks.',
      ),
    );

    final finishedAt = DateTime.now().toUtc();
    var penalty = 0;
    var hasCritical = false;
    for (final f in findings) {
      if (f.severity == 'critical') {
        penalty += 45;
        hasCritical = true;
      } else if (f.severity == 'high') {
        penalty += 25;
      } else if (f.severity == 'medium') {
        penalty += 15;
      } else {
        penalty += 5;
      }
    }
    final score = (100 - penalty).clamp(0, 100);
    final status = hasCritical
        ? 'critical'

        : findings.isNotEmpty
            ? 'at_risk'
            : 'safe';

    return DeviceScanResult(
      id: 'mobile-${finishedAt.millisecondsSinceEpoch}',
      mode: 'mobile_audit',
      deviceType: !kIsWeb && Platform.isIOS ? 'ios' : 'android',
      startedAt: startedAt,
      finishedAt: finishedAt,
      overallStatus: status,
      score: score,
      openCount: findings.length,
      findingsCount: findings.length,
      findings: findings,
      notChecked: notChecked,
      coverage: ScanCoverage(
        roots: const ['device_integrity', 'auth_posture', 'os_patch'],
        filesScanned: checksCompleted,
        permissionSkipped: 0,
        protectedSkipped: 0,
        truncated: false,
        stopReason: null,
      ),
      cancelled: false,
      findingsTruncated: false,
    );
  }
}
