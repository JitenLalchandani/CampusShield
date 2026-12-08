import 'dart:convert';
import 'dart:io';

import 'package:campusshield_app/api.dart';
import 'package:campusshield_app/services/link_inspector_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

Map<String, dynamic> fixture(String name) =>
    jsonDecode(File('test/fixtures/$name').readAsStringSync()) as Map<String, dynamic>;

class Recorder {
  Recorder(this.reply);

  final Future<Map<String, dynamic>> Function(String url) reply;
  final sent = <String>[];

  Future<Map<String, dynamic>> call(String url) {
    sent.add(url);
    return reply(url);
  }
}

LinkInspectorService serviceFor(Recorder recorder) => LinkInspectorService(check: recorder.call);

Recorder serverReturns(String name) => Recorder((_) async => fixture(name));
Recorder unreachable([int status = 0]) => Recorder((_) async => throw ApiException('down', status));

void main() {
  group('online verdicts from the recorded server', () {
    test('no signs is Safe', () async {
      final r = await serviceFor(serverReturns('web_check_no_signs.json')).inspect('https://github.com/');
      expect(r.verdict, LinkVerdict.safe);
      expect(r.isOnline, isTrue);
      expect(r.signals, isEmpty);
      expect(r.needsConfirmation, isFalse);
      expect(r.notChecked, isNotEmpty);
    });

    test('warn is Suspicious and lists the reasons', () async {
      final r = await serviceFor(serverReturns('web_check_warn_ip.json')).inspect('http://192.168.1.5/');
      expect(r.verdict, LinkVerdict.suspicious);
      expect(r.signals.map((s) => s.id), containsAll(['ip-host', 'no-tls']));
      expect(r.score, 50);
      expect(r.needsConfirmation, isTrue);
    });

    test('block from the block list is Blocked and names the list', () async {
      final r = await serviceFor(serverReturns('web_check_block_list.json')).inspect('https://evil.example/');
      expect(r.verdict, LinkVerdict.blocked);
      expect(r.listKind, 'blocklist');
      expect(r.listEntry, 'evil.example');
    });

    test('a shortener below the warn score stays Safe but needs a second look', () async {
      final r = await serviceFor(serverReturns('web_check_shortener.json')).inspect('https://bit.ly/abc');
      expect(r.verdict, LinkVerdict.safe);
      expect(r.signals.single.id, 'shortener');
      expect(r.needsConfirmation, isTrue);
    });
  });

  group('privacy', () {
    test('sends only the site address, never path, query, fragment or userinfo', () async {
      final recorder = serverReturns('web_check_no_signs.json');
      await serviceFor(recorder).inspect('https://someone:secret99@shop.example.com:8443/login?session=abc#frag');
      expect(recorder.sent.single, 'https://shop.example.com:8443');
      expect(recorder.sent.single, isNot(contains('session')));
      expect(recorder.sent.single, isNot(contains('secret99')));
    });

    test('an "@" trick is caught on the device and raises the verdict', () async {
      final r = await serviceFor(serverReturns('web_check_no_signs.json'))
          .inspect('https://paypal.com@evil.example/');
      expect(r.verdict, LinkVerdict.suspicious);
      expect(r.signals.map((s) => s.id), contains('userinfo'));
      expect(r.sentToServer, 'https://evil.example');
    });

    test('a link without a scheme is checked as https', () async {
      final recorder = serverReturns('web_check_no_signs.json');
      final r = await serviceFor(recorder).inspect('github.com/team/repo');
      expect(recorder.sent.single, 'https://github.com');
      expect(r.link, 'https://github.com/team/repo');
    });

    test('links that run code or are not websites never reach the server', () async {
      final recorder = serverReturns('web_check_no_signs.json');
      final service = serviceFor(recorder);

      final js = await service.inspect('javascript:alert(1)');
      expect(js.verdict, LinkVerdict.blocked);
      expect(js.openable, isFalse);

      final mail = await service.inspect('mailto:a@b.com');
      expect(mail.verdict, LinkVerdict.suspicious);
      expect(mail.openable, isFalse);

      expect(recorder.sent, isEmpty);
    });
  });

  group('offline fallback', () {
    test('unreachable server falls back to local checks and says why', () async {
      final r = await serviceFor(unreachable()).inspect('http://192.168.1.5/login');
      expect(r.source, LinkSource.local);
      expect(r.verdict, LinkVerdict.suspicious);
      expect(r.signals.map((s) => s.id), containsAll(['ip-host', 'no-tls']));
      expect(r.fallbackReason, contains('could not be reached'));
      expect(r.notChecked.first, contains('block lists'));
    });

    test('plain http to a normal site is only a small warning', () async {
      final r = await serviceFor(unreachable()).inspect('http://example.com');
      expect(r.verdict, LinkVerdict.safe);
      expect(r.signals.single.id, 'no-tls');
    });

    test('flags "@" userinfo, shorteners, suspicious endings and look-alike characters', () async {
      final service = serviceFor(unreachable());
      expect((await service.inspect('https://paypal.com@evil.example/')).verdict, LinkVerdict.suspicious);
      expect((await service.inspect('https://bit.ly/x')).signals.single.id, 'shortener');
      expect((await service.inspect('https://invoice.zip/')).signals.single.id, 'suspicious-tld');
      expect((await service.inspect('https://xn--pypal-4ve.com/')).signals.single.id, 'punycode');
    });

    test('stacked signals reach Suspicious', () async {
      final r = await serviceFor(unreachable()).inspect('http://bit.ly.free-gift.zip@x.top/');
      expect(r.verdict, LinkVerdict.suspicious);
    });

    test('a clean https link is Safe with no signals', () async {
      final r = await serviceFor(unreachable()).inspect('https://www.example.edu/events');
      expect(r.verdict, LinkVerdict.safe);
      expect(r.signals, isEmpty);
    });

    test('auth, rate limit and server errors also fall back, with the right reason', () async {
      expect((await serviceFor(unreachable(401)).inspect('https://a.example')).fallbackReason, contains('Sign in'));
      expect((await serviceFor(unreachable(429)).inspect('https://a.example')).fallbackReason, contains('limiting'));
      expect((await serviceFor(unreachable(500)).inspect('https://a.example')).fallbackReason, contains('500'));
    });

    test('a 400 from the server is an input error, not a fallback', () async {
      final service = serviceFor(Recorder((_) async => throw const ApiException('Not a valid link.', 400)));
      await expectLater(service.inspect('https://a.example'), throwsA(isA<LinkInputException>()));
    });
  });

  group('input handling', () {
    test('rejects empty, spaced, single-word and oversized input', () {
      expect(() => prepareLink('  '), throwsA(isA<LinkInputException>()));
      expect(() => prepareLink('hello world'), throwsA(isA<LinkInputException>()));
      expect(() => prepareLink('hello'), throwsA(isA<LinkInputException>()));
      expect(() => prepareLink('https://a.example/${'x' * 2100}'), throwsA(isA<LinkInputException>()));
    });

    test('siteAddressOnly drops everything after the host', () {
      expect(siteAddressOnly(Uri.parse('http://a.b.example:81/p?q=1#f')), 'http://a.b.example:81');
    });
  });

  group('through ApiClient', () {
    test('posts only the site address to /api/web/check', () async {
      late http.Request seen;
      final api = ApiClient(httpClient: MockClient((req) async {
        seen = req;
        return http.Response(jsonEncode(fixture('web_check_warn_ip.json')), 200,
            headers: {'content-type': 'application/json'});
      }))
        ..configure(baseUrl: 'http://127.0.0.1:3999');

      final r = await LinkInspectorService.forApi(api).inspect('http://192.168.1.5/private/path?x=1');
      expect(seen.method, 'POST');
      expect(seen.url.path, '/api/web/check');
      expect(jsonDecode(seen.body), {'url': 'http://192.168.1.5'});
      expect(r.verdict, LinkVerdict.suspicious);
    });

    test('an unreachable server falls back locally', () async {
      final api = ApiClient(httpClient: MockClient((_) async => throw const SocketException('down')))
        ..configure(baseUrl: 'http://127.0.0.1:3999');
      final r = await LinkInspectorService.forApi(api).inspect('http://192.168.1.5/');
      expect(r.source, LinkSource.local);
    });
  });
}
