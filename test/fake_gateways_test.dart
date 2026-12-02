import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('Fake gateways', () {
    test(
      'FakeAuthGateway records calls, guest upgrade token, and revokeRemote flags',
      () async {
        final gateway = FakeAuthGateway();
        addTearDown(gateway.dispose);

        final events = <AuthSessionEvent>[];
        final sub = gateway.sessionEvents.listen(events.add);
        addTearDown(sub.cancel);

        final guest = await gateway.ensureGuestSession();
        expect(guest?.isAnonymous, isTrue);
        expect(gateway.currentGuestAccessToken, 'fake-guest-token');

        final outcome = await gateway.signInWithGoogle();
        expect(outcome, isA<AuthAuthenticated>());
        expect(gateway.currentFormalUser?.userId, 'google-user-1');
        expect(gateway.currentGuestAccessToken, isNull);

        final token = await gateway.refreshAndGetAccessToken(
          forceRefresh: true,
        );
        expect(token, 'fake-access-token');
        expect(gateway.forceRefreshAccessTokenCalls, 1);

        await gateway.signOut(revokeRemote: false);
        expect(gateway.currentFormalUser, isNull);
        expect(gateway.signOutRevokeRemoteHistory, <bool>[false]);

        await Future<void>.delayed(Duration.zero);
        expect(events.whereType<AuthGuestReady>().length, 1);
        final signedIn = events.whereType<AuthSessionSignedIn>().single;
        expect(signedIn.guestAccessToken, 'fake-guest-token');
        expect(events.whereType<AuthSessionSignedOut>().length, 1);
      },
    );

    test(
      'FakeSocialAuthClient and FakeAccountDeletionGateway track invocations',
      () async {
        final social = FakeSocialAuthClient(provider: SocialAuthProvider.apple);
        expect(await social.isSupported(), isTrue);
        expect(await social.signIn(), isA<AuthAuthenticated>());
        await social.signOut();
        expect(social.signInCalls, 1);
        expect(social.signOutCalls, 1);

        final deletion = FakeAccountDeletionGateway(
          nextResult: const DeleteAccountResult.alreadyDeleted(),
        );
        final res = await deletion.deleteAccount();
        expect(res.isSuccess, isTrue);
        expect(deletion.deleteAccountCalls, 1);
      },
    );
  });
}
