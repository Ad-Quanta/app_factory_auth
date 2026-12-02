import 'dart:async';
import 'dart:convert';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sign_in_with_apple/sign_in_with_apple.dart';

void main() {
  const config = AppAuthConfig(
    googleWebClientId: 'web-client-id',
    browserOAuthRedirectUri: 'myapp://login-callback',
    browserOAuthTimeout: Duration(milliseconds: 200),
    browserReturnGrace: Duration(milliseconds: 25),
  );

  group('NativeAppleSignInClient', () {
    test(
      'uses rawNonce + sha256 on iOS native and persists full name best-effort',
      () async {
        String? seenHashedNonce;
        String? seenRawNonce;
        String? persistedName;

        final client = NativeAppleSignInClient.custom(
          config: config,
          platform: TargetPlatform.iOS,
          isWeb: false,
          isAppleAvailable: () async => true,
          generateRawNonce: () => 'raw-secret-nonce-123',
          acquireNativeCredential: ({required String hashedNonce}) async {
            seenHashedNonce = hashedNonce;
            return const AppleCredentialPayload(
              identityToken: 'apple-id-token',
              givenName: 'Ada',
              familyName: 'Lovelace',
            );
          },
          exchangeIdToken:
              ({required String idToken, required String rawNonce}) async {
                seenRawNonce = rawNonce;
                return const AuthIdentity(
                  userId: 'u-apple',
                  isAnonymous: false,
                  emailVerified: true,
                  provider: 'apple',
                );
              },
          persistFullName: (String name) async {
            persistedName = name;
            throw Exception(
              'best-effort metadata error should not fail signIn',
            );
          },
          launchBrowserOAuth: ({String? redirectTo}) async => false,
          browserSessionStream: () => const Stream<AuthIdentity?>.empty(),
          logger: FakeAppLogger(),
        );

        final outcome = await client.signIn();
        expect(outcome, isA<AuthAuthenticated>());
        final identity = (outcome as AuthAuthenticated).identity;
        expect(identity.userId, 'u-apple');
        expect(identity.displayName, 'Ada Lovelace');
        expect(seenRawNonce, 'raw-secret-nonce-123');
        expect(
          seenHashedNonce,
          sha256.convert(utf8.encode('raw-secret-nonce-123')).toString(),
        );
        expect(persistedName, 'Ada Lovelace');
      },
    );

    test('maps iOS native cancellation cleanly', () async {
      final client = NativeAppleSignInClient.custom(
        config: config,
        platform: TargetPlatform.iOS,
        isWeb: false,
        isAppleAvailable: () async => true,
        generateRawNonce: () => 'nonce',
        acquireNativeCredential: ({required String hashedNonce}) async {
          throw const SignInWithAppleAuthorizationException(
            code: AuthorizationErrorCode.canceled,
            message: 'cancelled',
          );
        },
        exchangeIdToken:
            ({required String idToken, required String rawNonce}) async => null,
        persistFullName: (_) async {},
        launchBrowserOAuth: ({String? redirectTo}) async => false,
        browserSessionStream: () => const Stream<AuthIdentity?>.empty(),
      );

      expect(await client.signIn(), const AuthOutcome.cancelled());
    });

    test(
      'browser OAuth on Android preserves guest session and observes foreground return',
      () async {
        var guestClearedBeforeLaunch = false;
        final sessionController = StreamController<AuthIdentity?>.broadcast();
        addTearDown(sessionController.close);

        final observers = <WidgetsBindingObserver>[];

        final client = NativeAppleSignInClient.custom(
          config: config,
          platform: TargetPlatform.android,
          isWeb: false,
          isAppleAvailable: () async => false,
          generateRawNonce: () => 'unused',
          acquireNativeCredential: ({required String hashedNonce}) async {
            throw UnimplementedError();
          },
          exchangeIdToken:
              ({required String idToken, required String rawNonce}) async =>
                  null,
          persistFullName: (_) async {},
          launchBrowserOAuth: ({String? redirectTo}) async {
            expect(redirectTo, 'myapp://login-callback');
            expect(guestClearedBeforeLaunch, isFalse);
            return true;
          },
          browserSessionStream: () => sessionController.stream,
          addLifecycleObserver: observers.add,
          removeLifecycleObserver: observers.remove,
        );

        // Case 1: User returns to foreground without signing in -> cancelled after grace.
        final cancelFuture = client.signIn();
        await Future<void>.delayed(Duration.zero);
        expect(observers.length, 1);

        observers.single.didChangeAppLifecycleState(AppLifecycleState.paused);
        observers.single.didChangeAppLifecycleState(AppLifecycleState.resumed);

        expect(await cancelFuture, const AuthOutcome.cancelled());
        expect(observers, isEmpty);

        // Case 2: Deep link completes within the 2s grace window -> authenticated.
        final successFuture = client.signIn();
        await Future<void>.delayed(Duration.zero);
        expect(observers.length, 1);

        observers.single.didChangeAppLifecycleState(AppLifecycleState.paused);
        observers.single.didChangeAppLifecycleState(AppLifecycleState.resumed);
        // Anonymous emission is ignored; formal Apple identity completes flow.
        sessionController.add(
          const AuthIdentity(
            userId: 'guest-still-here',
            isAnonymous: true,
            emailVerified: false,
            provider: 'anonymous',
          ),
        );
        sessionController.add(
          const AuthIdentity(
            userId: 'apple-browser-user',
            isAnonymous: false,
            emailVerified: true,
            provider: 'apple',
          ),
        );

        final successOutcome = await successFuture;
        expect(successOutcome, isA<AuthAuthenticated>());
        expect(
          (successOutcome as AuthAuthenticated).identity.userId,
          'apple-browser-user',
        );
        expect(observers, isEmpty);
      },
    );
  });
}
