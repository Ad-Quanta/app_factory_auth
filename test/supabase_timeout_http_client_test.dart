import 'dart:async';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;

class _FakeHttpClient extends http.BaseClient {
  _FakeHttpClient(this._handler);

  final Future<http.StreamedResponse> Function(http.BaseRequest request)
  _handler;
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) =>
      _handler(request);

  @override
  void close() {
    closed = true;
  }
}

void main() {
  group('SupabaseTimeoutHttpClient', () {
    test('times out when initial send hangs', () async {
      final inner = _FakeHttpClient(
        (_) => Completer<http.StreamedResponse>().future,
      );
      final client = SupabaseTimeoutHttpClient(
        inner,
        timeout: const Duration(milliseconds: 25),
      );

      await expectLater(
        client.get(Uri.parse('https://example.supabase.co/auth/v1/user')),
        throwsA(isA<TimeoutException>()),
      );
      client.close();
      expect(inner.closed, isTrue);
    });

    test('times out when response stream stalls after headers', () async {
      final controller = StreamController<List<int>>();
      addTearDown(controller.close);

      final inner = _FakeHttpClient((_) async {
        controller.add('{"partial":'.codeUnits);
        return http.StreamedResponse(controller.stream, 200);
      });
      final client = SupabaseTimeoutHttpClient(
        inner,
        timeout: const Duration(milliseconds: 25),
      );

      await expectLater(
        client.get(Uri.parse('https://example.supabase.co/rest/v1/items')),
        throwsA(isA<TimeoutException>()),
      );
    });

    test('streams normal response within timeout', () async {
      final inner = _FakeHttpClient((_) async {
        return http.StreamedResponse(
          Stream<List<int>>.value('ok'.codeUnits),
          200,
        );
      });
      final client = SupabaseTimeoutHttpClient(
        inner,
        timeout: const Duration(seconds: 2),
      );

      final response = await client.get(
        Uri.parse('https://example.supabase.co/rest/v1/ok'),
      );
      expect(response.statusCode, 200);
      expect(response.body, 'ok');
    });
  });
}
