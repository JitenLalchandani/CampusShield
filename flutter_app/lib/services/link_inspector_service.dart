import '../api.dart';

enum LinkVerdict { safe, suspicious, blocked }

/// Where a verdict came from.
enum LinkSource { server, local }

/// A link that cannot be inspected at all (empty, too long, or not a web address).
class LinkInputException implements Exception {
  const LinkInputException(this.message);

  final String message;

  @override
  String toString() => message;
}

class LinkSignal {
  const LinkSignal({required this.id, required this.points, required this.detail});

  final String id;
  final int points;
  final String detail;

  factory LinkSignal.fromJson(Map<String, dynamic> json) => LinkSignal(
        id: '${json['id'] ?? ''}',
        points: json['points'] is num ? (json['points'] as num).toInt() : 0,
        detail: '${json['detail'] ?? ''}',
      );
}

class LinkInspection {
  const LinkInspection({
    required this.link,
    required this.host,
    required this.verdict,
    required this.score,
    required this.signals,
    required this.source,
    required this.notChecked,
    required this.openable,
    this.listKind,
    this.listEntry,
    this.fallbackReason,
    this.sentToServer,
  });

  /// The link as the person gave it, with a scheme added when it had none.
  final String link;
  final String host;
  final LinkVerdict verdict;
  final int score;
  final List<LinkSignal> signals;
  final LinkSource source;
  final List<String> notChecked;

  /// Only http and https links can be opened in a browser.
  final bool openable;

  /// `allowlist`, `blocklist` or `feed` when a list decided the verdict.
  final String? listKind;
  final String? listEntry;

  /// Why the server was not used, when [source] is local.
  final String? fallbackReason;

  /// What left the device: only the site address, never the path, query or "@" text.
  final String? sentToServer;

  bool get isOnline => source == LinkSource.server;

  /// Anything worth a second look before opening.
  bool get needsConfirmation => verdict != LinkVerdict.safe || signals.isNotEmpty;
}

typedef LinkCheck = Future<Map<String, dynamic>> Function(String url);

const _runsCodeSchemes = {'javascript', 'data', 'vbscript', 'blob'};
const _shorteners = {
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'tiny.cc', 'shorturl.at'
};
const _suspiciousTlds = {'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'click', 'xyz'};
const _warnScore = 40;

const localNotChecked = [
  'The page itself was not opened, so its content was not looked at.',
  'Redirects were not followed, so a shortened link\'s real destination is unknown.',
  'No outside reputation service was asked about this link.',
];

final _ipv4 = RegExp(r'^\d{1,3}(\.\d{1,3}){3}$');

bool _isIp(String host) => _ipv4.hasMatch(host) || host.contains(':');

/// Inspects links without opening them. The server check gets only the site address; if the
/// server cannot be reached, the same kind of checks run on this device instead.
class LinkInspectorService {
  LinkInspectorService({required LinkCheck check}) : _check = check;

  factory LinkInspectorService.forApi(ApiClient api) => LinkInspectorService(check: api.checkLink);

  final LinkCheck _check;

  Future<LinkInspection> inspect(String raw) async {
    final prepared = prepareLink(raw);
    final uri = prepared.uri;

    if (!{'http', 'https'}.contains(uri.scheme)) return _nonWebLink(prepared);

    final local = analyzeLocally(uri);
    final sent = siteAddressOnly(uri);

    try {
      final json = await _check(sent);
      return _fromServer(json, prepared, local, sent);
    } on ApiException catch (error) {
      if (error.status == 400) throw LinkInputException(error.message);
      return _fromLocal(prepared, local, _reasonFor(error));
    }
  }

  LinkInspection _nonWebLink(PreparedLink prepared) {
    final scheme = prepared.uri.scheme;
    final runs = _runsCodeSchemes.contains(scheme);
    final detail = runs
        ? 'A $scheme: link runs code or embeds a page. It is not a website address.'
        : 'A $scheme: link is not a website address, so it cannot be checked here.';
    return LinkInspection(
      link: prepared.link,
      host: '',
      verdict: runs ? LinkVerdict.blocked : LinkVerdict.suspicious,
      score: runs ? 100 : _warnScore,
      signals: [LinkSignal(id: runs ? 'runs-code' : 'not-web', points: runs ? 100 : _warnScore, detail: detail)],
      source: LinkSource.local,
      notChecked: localNotChecked,
      openable: false,
    );
  }

  LinkInspection _fromLocal(PreparedLink prepared, List<LinkSignal> signals, String reason) {
    final score = signals.fold<int>(0, (sum, s) => sum + s.points).clamp(0, 100);
    return LinkInspection(
      link: prepared.link,
      host: prepared.uri.host,
      verdict: score >= _warnScore ? LinkVerdict.suspicious : LinkVerdict.safe,
      score: score,
      signals: signals,
      source: LinkSource.local,
      notChecked: [
        'Your server\'s block lists and phishing feed were not used.',
        ...localNotChecked,
      ],
      openable: true,
      fallbackReason: reason,
    );
  }

  LinkInspection _fromServer(
    Map<String, dynamic> json,
    PreparedLink prepared,
    List<LinkSignal> local,
    String sent,
  ) {
    final signals = (json['signals'] is List ? json['signals'] as List : const [])
        .whereType<Map>()
        .map((s) => LinkSignal.fromJson(Map<String, dynamic>.from(s)))
        .toList();

    // The server never saw the text before "@", so that check can only happen here.
    final extra = local.where((s) => s.id == 'userinfo').toList();
    signals.addAll(extra);

    final serverScore = json['score'] is num ? (json['score'] as num).toInt() : 0;
    final warnScore = json['warnScore'] is num ? (json['warnScore'] as num).toInt() : _warnScore;
    final score = (serverScore + extra.fold<int>(0, (sum, s) => sum + s.points)).clamp(0, 100);
    final list = json['list'] is Map ? Map<String, dynamic>.from(json['list'] as Map) : null;

    final verdictText = '${json['verdict']}';
    final LinkVerdict verdict;
    if (verdictText == 'block') {
      verdict = LinkVerdict.blocked;
    } else if (verdictText == 'warn' || (verdictText != 'allowed' && score >= warnScore)) {
      verdict = LinkVerdict.suspicious;
    } else {
      verdict = LinkVerdict.safe;
    }

    final notChecked = json['notChecked'] is List
        ? (json['notChecked'] as List).map((e) => '$e').toList()
        : localNotChecked;

    return LinkInspection(
      link: prepared.link,
      host: '${json['host'] ?? prepared.uri.host}',
      verdict: verdict,
      score: score,
      signals: signals,
      source: LinkSource.server,
      notChecked: notChecked,
      openable: true,
      listKind: list == null ? null : '${list['kind']}',
      listEntry: list == null ? null : '${list['entry']}',
      sentToServer: sent,
    );
  }

  String _reasonFor(ApiException error) {
    switch (error.status) {
      case 0:
        return 'The CampusShield server could not be reached.';
      case 401:
        return 'Sign in to use the server check.';
      case 429:
        return 'The server is limiting link checks right now.';
      default:
        return 'The server could not check this link (${error.status}).';
    }
  }
}

class PreparedLink {
  const PreparedLink(this.link, this.uri, this.schemeAdded);

  final String link;
  final Uri uri;
  final bool schemeAdded;
}

/// Trims and parses a pasted or scanned value. Adds https:// when there is no scheme.
PreparedLink prepareLink(String raw) {
  final text = raw.trim();

  if (text.isEmpty) throw const LinkInputException('Paste a link or scan a QR code first.');
  if (text.length > 2048) throw const LinkInputException('That link is too long to check.');
  if (RegExp(r'\s').hasMatch(text)) {
    throw LinkInputException(_notALink(text));
  }

  final hasScheme = RegExp(r'^[a-zA-Z][a-zA-Z0-9+.\-]*://').hasMatch(text) ||
      RegExp(r'^(javascript|data|vbscript|blob|file|mailto|tel|sms|intent):', caseSensitive: false).hasMatch(text);

  final link = hasScheme ? text : 'https://$text';
  final uri = Uri.tryParse(link);

  if (uri == null || (!hasScheme && !uri.host.contains('.') && !_isIp(uri.host))) {
    throw LinkInputException(_notALink(text));
  }
  if ({'http', 'https'}.contains(uri.scheme.toLowerCase()) && uri.host.isEmpty) {
    throw LinkInputException(_notALink(text));
  }

  return PreparedLink(link, uri, !hasScheme);
}

String _notALink(String text) {
  final shown = text.length > 80 ? '${text.substring(0, 80)}…' : text;
  return 'This is text, not a web link: "$shown"';
}

/// `scheme://host[:port]` and nothing else: no path, query, fragment or "@" text.
String siteAddressOnly(Uri uri) => Uri(
      scheme: uri.scheme,
      host: uri.host,
      port: uri.hasPort ? uri.port : null,
    ).toString();

/// Checks that need only the text of the link. Mirrors the server's checks that do not
/// depend on its lists.
List<LinkSignal> analyzeLocally(Uri uri) {
  final signals = <LinkSignal>[];
  void add(String id, int points, String detail) => signals.add(LinkSignal(id: id, points: points, detail: detail));

  final host = uri.host.toLowerCase();
  final labels = host.split('.');
  final ip = _isIp(host);

  if (ip) add('ip-host', 40, 'The link uses a numeric address instead of a website name.');

  if (uri.userInfo.isNotEmpty) {
    final shown = uri.userInfo.split(':').first;
    final clipped = shown.length > 40 ? shown.substring(0, 40) : shown;
    add('userinfo', 40, 'Text before an "@" in the link ("$clipped") can make it look like a different site. The real site is $host.');
  }

  if (uri.scheme == 'http') {
    add('no-tls', 10, 'The link does not use HTTPS, so anything typed on it is sent unprotected.');
  }

  if (!ip) {
    final registrable = labels.length >= 2 ? labels.sublist(labels.length - 2).join('.') : host;
    if (_shorteners.contains(registrable)) {
      add('shortener', 15, 'This is a link shortener. The real destination is hidden and CampusShield does not follow redirects.');
    }
    final tld = labels.last;
    if (_suspiciousTlds.contains(tld)) {
      add('suspicious-tld', 10, '.$tld endings are common on throwaway sites, and .zip and .mov also look like file names.');
    }
    if (labels.any((label) => label.startsWith('xn--'))) {
      add('punycode', 15, 'The address uses international characters that can imitate another site.');
    }
  }

  return signals;
}
