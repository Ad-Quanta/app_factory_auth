import 'dart:async';
import 'dart:convert';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

String _fakeJwtWithAud(String aud) {
  final header = base64Url.encode(utf8.encode('{"alg":"RS256"}'));
  final payload = base64Url.encode(utf8.encode('{"aud":"$aud","sub":"123"}'));
  return '$header.$payload.sig';
}

void main() {
  const config = AppAuthConfig(
    googleWebClientId: 'web-client-id',
    googleIosClientId: 'ios-client-id',
    googleTokenExchangeTimeout: Duration(milliseconds: 30),
    googleSignOutTimeout: Duration(milliseconds: 30),
  );

  group('NativeGoogleSignInClient', () {
    test(
      'initializes once and retries if a prior initialization failed',
      () async {
        var initCalls = 0;
        final client = NativeGoogleSignInClient.custom(
          config: config,
          initialize:
              ({String? clientId, required String serverClientId}) async {
                initCalls++;
                if (initCalls == 1) {
                  throw Exception('transient init failure');
                }
                expect(clientId, 'ios-client-id');
                expect(serverClientId, 'web-client-id');
              },
          supportsAuthenticate: () => true,
          authenticate: () async => _fakeJwtWithAud('web-client-id'),
          exchangeIdToken: ({required String idToken}) async {
            return const AuthIdentity(
              userId: 'u-google',
              isAnonymous: false,
              emailVerified: true,
              provider: 'google',
            );
          },
          signOutDelegate: () async {},
        );

        final first = await client.signIn();
        expect(first, isA<AuthFailedOutcome>());

        final second = await client.signIn();
        expect(second, isA<AuthAuthenticated>());

        final third = await client.signIn();
        expect(third, isA<AuthAuthenticated>());
        expect(initCalls, 2);
      },
    );

    test(
      'diagnoses audience mismatch precisely without misclassifying other 400s',
      () async {
        final logger = FakeAppLogger();

        // Case 1: Explicit aud mismatch on 400.
        final mismatchedClient = NativeGoogleSignInClient.custom(
          config: config,
          initialize:
              ({String? clientId, required String serverClientId}) async {},
          supportsAuthenticate: () => true,
          authenticate: () async => _fakeJwtWithAud('wrong-client-id'),
          exchangeIdToken: ({required String idToken}) async {
            throw const AuthException('Token rejected', statusCode: '400');
          },
          signOutDelegate: () async {},
          logger: logger,
        );

        final mismatchOutcome = await mismatchedClient.signIn();
        expect(mismatchOutcome, isA<AuthFailedOutcome>());
        final mismatchFailure = (mismatchOutcome as AuthFailedOutcome).failure;
        expect(mismatchFailure.kind, AuthFailureKind.configuration);
        expect(mismatchFailure.code, 'GOOGLE_AUDIENCE_MISMATCH');

        // Case 2: Generic HTTP 400 with matching aud and bad_jwt is NOT GOOGLE_AUDIENCE_MISMATCH.
        final generic400Client = NativeGoogleSignInClient.custom(
          config: config,
          initialize:
              ({String? clientId, required String serverClientId}) async {},
          supportsAuthenticate: () => true,
          authenticate: () async => _fakeJwtWithAud('web-client-id'),
          exchangeIdToken: ({required String idToken}) async {
            throw const AuthException(
              'invalid jwt signature',
              statusCode: '400',
              code: 'bad_jwt',
            );
          },
          signOutDelegate: () async {},
          logger: logger,
        );

        final genericOutcome = await generic400Client.signIn();
        expect(genericOutcome, isA<AuthFailedOutcome>());
        final genericFailure = (genericOutcome as AuthFailedOutcome).failure;
        expect(genericFailure.code, isNot('GOOGLE_AUDIENCE_MISMATCH'));
        expect(genericFailure.kind, AuthFailureKind.invalidCredentials);
      },
    );

    test(
      'maps cancellation, exchange timeout, and bounded signOut timeout',
      () async {
        final cancelledClient = NativeGoogleSignInClient.custom(
          config: config,
          initialize:
              ({String? clientId, required String serverClientId}) async {},
          supportsAuthenticate: () => true,
          authenticate: () async => throw const GoogleSignInException(
            code: GoogleSignInExceptionCode.canceled,
          ),
          exchangeIdToken: ({required String idToken}) async => null,
          signOutDelegate: () async {},
        );
        expect(await cancelledClient.signIn(), const AuthOutcome.cancelled());

        final timeoutClient = NativeGoogleSignInClient.custom(
          config: config,
          initialize:
              ({String? clientId, required String serverClientId}) async {},
          supportsAuthenticate: () => true,
          authenticate: () async => _fakeJwtWithAud('web-client-id'),
          exchangeIdToken: ({required String idToken}) async {
            throw TimeoutException('exchange hung');
          },
          signOutDelegate: () => Completer<void>().future,
        );

        final exchangeOutcome = await timeoutClient.signIn();
        expect(
          (exchangeOutcome as AuthFailedOutcome).failure.code,
          'GOOGLE_TOKEN_EXCHANGE_TIMEOUT',
        );

        await expectLater(
          timeoutClient.signOut(),
          throwsA(
            isA<AuthFailure>().having(
              (f) => f.code,
              'code',
              'GOOGLE_SIGN_OUT_TIMEOUT',
            ),
          ),
        );
      },
    );

    test(
      'serializes in-flight signOut before calling authenticate on immediate signIn',
      () async {
        final events = <String>[];
        final signOutGate = Completer<void>();

        final client = NativeGoogleSignInClient.custom(
          config: const AppAuthConfig(
            googleWebClientId: 'web-client-id',
            googleIosClientId: 'ios-client-id',
            googleTokenExchangeTimeout: Duration(milliseconds: 50),
            googleSignOutTimeout: Duration(milliseconds: 200),
          ),
          initialize:
              ({String? clientId, required String serverClientId}) async {},
          supportsAuthenticate: () => true,
          authenticate: () async {
            events.add('authenticate');
            return _fakeJwtWithAud('web-client-id');
          },
          exchangeIdToken: ({required String idToken}) async {
            events.add('exchange');
            return const AuthIdentity(
              userId: 'u-google-next',
              isAnonymous: false,
              emailVerified: true,
              provider: 'google',
            );
          },
          signOutDelegate: () async {
            events.add('signOut:start');
            await signOutGate.future;
            events.add('signOut:end');
          },
        );

        final signOutFuture = client.signOut();
        // Allow signOut up to _signOutDelegate() suspension.
        await Future<void>.delayed(Duration.zero);
        expect(client.hasPendingSignOut, isTrue);

        final signInFuture = client.signIn();
        // Give signIn microtasks plenty of turns; authenticate must still wait.
        await Future<void>.delayed(const Duration(milliseconds: 20));
        expect(events, <String>['signOut:start']);
        expect(client.hasPendingSignOut, isTrue);

        signOutGate.complete();
        await signOutFuture;
        final outcome = await signInFuture;

        expect(client.hasPendingSignOut, isFalse);
        expect(outcome, isA<AuthAuthenticated>());
        expect(events, <String>[
          'signOut:start',
          'signOut:end',
          'authenticate',
          'exchange',
        ]);
      },
    );

    test(
      'unblocks immediate signIn after googleSignOutTimeout when signOut hangs and clears pending state',
      () async {
        final events = <String>[];
        final logger = FakeAppLogger();
        final hungSignOut = Completer<void>();

        final client = NativeGoogleSignInClient.custom(
          config: const AppAuthConfig(
            googleWebClientId: 'web-client-id',
            googleIosClientId: 'ios-client-id',
            googleTokenExchangeTimeout: Duration(milliseconds: 50),
            googleSignOutTimeout: Duration(milliseconds: 30),
          ),
          initialize:
              ({String? clientId, required String serverClientId}) async {},
          supportsAuthenticate: () => true,
          authenticate: () async {
            events.add('authenticate');
            return _fakeJwtWithAud('web-client-id');
          },
          exchangeIdToken: ({required String idToken}) async {
            return const AuthIdentity(
              userId: 'u-google-after-timeout',
              isAnonymous: false,
              emailVerified: true,
              provider: 'google',
            );
          },
          signOutDelegate: () => hungSignOut.future,
          logger: logger,
        );

        final signOutFuture = client.signOut().catchError((_) {});
        await Future<void>.delayed(Duration.zero);
        expect(client.hasPendingSignOut, isTrue);

        final outcome = await client.signIn();
        await signOutFuture;

        expect(client.hasPendingSignOut, isFalse);
        expect(outcome, isA<AuthAuthenticated>());
        expect(events, <String>['authenticate']);
        expect(logger.entries.any((r) => r.level == AppLogLevel.warn), isTrue);

        // Subsequent signIn proceeds immediately after _pendingSignOut cleared.
        final secondOutcome = await client.signIn();
        expect(secondOutcome, isA<AuthAuthenticated>());
        expect(events, <String>['authenticate', 'authenticate']);
      },
    );
  });
}
