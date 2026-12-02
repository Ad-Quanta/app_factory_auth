import 'dart:async';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

User _buildUser({required String id, required bool isAnonymous}) {
  return User(
    id: id,
    appMetadata: <String, dynamic>{
      'provider': isAnonymous ? 'anonymous' : 'email',
    },
    userMetadata: const <String, dynamic>{},
    aud: 'authenticated',
    createdAt: '2026-12-01T00:00:00.000Z',
    isAnonymous: isAnonymous,
  );
}

void main() {
  group('SupabaseGuestBootstrap', () {
    test(
      'shares a single in-flight anonymous sign-in across concurrent callers',
      () async {
        final completer = Completer<User?>();
        var signInCount = 0;

        final bootstrap = SupabaseGuestBootstrap.custom(
          readCurrentUser: () => null,
          signInAnonymously: () {
            signInCount++;
            return completer.future;
          },
          logger: FakeAppLogger(),
        );

        final f1 = bootstrap.ensureGuestSession();
        final f2 = bootstrap.ensureGuestSession();
        final f3 = bootstrap.ensureGuestSession();

        expect(signInCount, 1);

        completer.complete(_buildUser(id: 'guest-1', isAnonymous: true));
        final results = await Future.wait(<Future<AuthIdentity?>>[f1, f2, f3]);

        expect(results.map((u) => u?.userId), everyElement('guest-1'));
        expect(results.every((u) => u != null && u.isAnonymous), isTrue);
      },
    );

    test(
      'never masquerades an existing non-anonymous user as a guest',
      () async {
        var signInCount = 0;
        final bootstrap = SupabaseGuestBootstrap.custom(
          readCurrentUser: () => _buildUser(id: 'formal-1', isAnonymous: false),
          signInAnonymously: () async {
            signInCount++;
            return null;
          },
        );

        final result = await bootstrap.ensureGuestSession();
        expect(result, isNull);
        expect(signInCount, 0);
      },
    );

    test('returns existing anonymous user immediately without RPC', () async {
      var signInCount = 0;
      final bootstrap = SupabaseGuestBootstrap.custom(
        readCurrentUser: () =>
            _buildUser(id: 'guest-existing', isAnonymous: true),
        signInAnonymously: () async {
          signInCount++;
          return null;
        },
      );

      final result = await bootstrap.ensureGuestSession();
      expect(result?.userId, 'guest-existing');
      expect(result?.isAnonymous, isTrue);
      expect(signInCount, 0);
    });

    test(
      'logs warning and returns null when anonymous sign-in fails',
      () async {
        final logger = FakeAppLogger();
        final bootstrap = SupabaseGuestBootstrap.custom(
          readCurrentUser: () => null,
          signInAnonymously: () => throw const AuthException('network failed'),
          logger: logger,
        );

        final result = await bootstrap.ensureGuestSession();
        expect(result, isNull);
        expect(logger.entries.any((e) => e.level == AppLogLevel.warn), isTrue);
      },
    );
  });
}
