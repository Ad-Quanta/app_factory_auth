import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

User _makeUser({
  required String id,
  bool isAnonymous = false,
  String provider = 'email',
  String? email,
  String? emailConfirmedAt,
  List<UserIdentity>? identities,
}) {
  return User(
    id: id,
    appMetadata: <String, dynamic>{'provider': provider},
    userMetadata: const <String, dynamic>{},
    aud: 'authenticated',
    createdAt: '2026-12-01T00:00:00.000Z',
    isAnonymous: isAnonymous,
    email: email,
    emailConfirmedAt: emailConfirmedAt,
    identities: identities,
  );
}

String _makeJwt({required String tag, required int expiresAtSeconds}) {
  final header = base64Url.encode(utf8.encode('{"alg":"HS256","typ":"JWT"}'));
  final payload = base64Url.encode(
    utf8.encode('{"sub":"u","tag":"$tag","exp":$expiresAtSeconds}'),
  );
  return '$header.$payload.sig';
}

Session _makeSession({
  required User user,
  required String accessToken,
  required int expiresAtSeconds,
}) {
  final jwt = accessToken.split('.').length == 3
      ? accessToken
      : _makeJwt(tag: accessToken, expiresAtSeconds: expiresAtSeconds);
  return Session(
    accessToken: jwt,
    tokenType: 'bearer',
    user: user,
    expiresIn: 3600,
    refreshToken: 'refresh-token',
  );
}

class _FakeSupabaseAuthAdapter implements SupabaseAuthAdapter {
  _FakeSupabaseAuthAdapter({User? initialUser, Session? initialSession})
    : _currentUser = initialUser,
      _currentSession = initialSession;

  final StreamController<AuthState> _controller =
      StreamController<AuthState>.broadcast();

  User? _currentUser;
  Session? _currentSession;

  Future<AuthResponse> Function()? onRefreshSession;
  Future<AuthResponse> Function(String email, String password)?
  onSignInWithPassword;
  Future<AuthResponse> Function(String email, String password)? onSignUp;
  Future<AuthResponse> Function(String email, String token, OtpType type)?
  onVerifyOtp;
  Future<UserResponse> Function(String newPassword)? onUpdatePassword;
  Future<void> Function(SignOutScope scope)? onSignOut;

  final List<SignOutScope> signOutScopes = <SignOutScope>[];
  int refreshCalls = 0;

  @override
  User? get currentUser => _currentUser;

  @override
  Session? get currentSession => _currentSession;

  @override
  Stream<AuthState> get onAuthStateChange => _controller.stream;

  void setSession(Session? session, {AuthChangeEvent? emitEvent}) {
    _currentSession = session;
    _currentUser = session?.user;
    if (emitEvent != null) {
      _controller.add(AuthState(emitEvent, session));
    }
  }

  void emitError(Object error) {
    _controller.addError(error);
  }

  @override
  Future<AuthResponse> refreshSession() async {
    refreshCalls++;
    if (onRefreshSession != null) {
      final response = await onRefreshSession!();
      if (response.session != null) {
        _currentSession = response.session;
        _currentUser = response.session!.user;
      }
      return response;
    }
    return AuthResponse(session: _currentSession, user: _currentUser);
  }

  @override
  Future<AuthResponse> signInWithPassword({
    required String email,
    required String password,
  }) async {
    if (onSignInWithPassword != null) {
      final response = await onSignInWithPassword!(email, password);
      if (response.session != null) {
        _currentSession = response.session;
        _currentUser = response.session!.user;
      }
      return response;
    }
    throw UnimplementedError();
  }

  @override
  Future<AuthResponse> signUp({
    required String email,
    required String password,
    String? emailRedirectTo,
  }) async {
    if (onSignUp != null) {
      return onSignUp!(email, password);
    }
    throw UnimplementedError();
  }

  @override
  Future<AuthResponse> verifyOtp({
    required String email,
    required String token,
    required OtpType type,
  }) async {
    if (onVerifyOtp != null) {
      final res = await onVerifyOtp!(email, token, type);
      if (res.session != null) {
        _currentSession = res.session;
        _currentUser = res.session!.user;
      }
      return res;
    }
    throw UnimplementedError();
  }

  @override
  Future<void> resendSignup({
    required String email,
    String? emailRedirectTo,
  }) async {}

  @override
  Future<void> resetPasswordForEmail(
    String email, {
    String? redirectTo,
  }) async {}

  @override
  Future<UserResponse> updatePassword(String newPassword) async {
    if (onUpdatePassword != null) {
      return onUpdatePassword!(newPassword);
    }
    return UserResponse.fromJson(<String, dynamic>{
      'user': <String, dynamic>{
        'id': _currentUser?.id ?? 'u1',
        'app_metadata': _currentUser?.appMetadata ?? <String, dynamic>{},
        'user_metadata': _currentUser?.userMetadata ?? <String, dynamic>{},
        'aud': 'authenticated',
        'created_at': '2026-12-01T00:00:00.000Z',
        'email': _currentUser?.email,
        'email_confirmed_at': '2026-12-01T00:00:00.000Z',
      },
    });
  }

  @override
  Future<void> signOut({required SignOutScope scope}) async {
    signOutScopes.add(scope);
    _currentSession = null;
    _currentUser = null;
    _controller.add(const AuthState(AuthChangeEvent.signedOut, null));
    if (onSignOut != null) {
      await onSignOut!(scope);
    }
  }

  Future<void> dispose() => _controller.close();
}

void main() {
  final fixedNow = DateTime.utc(2026, 12, 1, 12, 0, 0);
  int epochSec(Duration offset) =>
      fixedNow.add(offset).millisecondsSinceEpoch ~/ 1000;

  group('SupabaseAuthGateway', () {
    test(
      'exposes only non-anonymous verified email or social logins as currentFormalUser',
      () async {
        final adapter = _FakeSupabaseAuthAdapter();
        final googleClient = FakeSocialAuthClient(
          provider: SocialAuthProvider.google,
        );
        final appleClient = FakeSocialAuthClient(
          provider: SocialAuthProvider.apple,
        );
        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(
            googleWebClientId: 'web-id',
            signOutScope: AuthSignOutScope.global,
          ),
          googleClient: googleClient,
          appleClient: appleClient,
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          now: () => fixedNow,
        );
        addTearDown(() async {
          await gateway.dispose();
          await adapter.dispose();
        });

        // 1. Anonymous user -> null formal user, guest token exposed.
        final anonUser = _makeUser(
          id: 'anon-1',
          isAnonymous: true,
          provider: 'anonymous',
        );
        final guestToken = _makeJwt(
          tag: 'guest-jwt',
          expiresAtSeconds: epochSec(const Duration(hours: 1)),
        );
        adapter.setSession(
          _makeSession(
            user: anonUser,
            accessToken: guestToken,
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        expect(gateway.currentFormalUser, isNull);
        expect(gateway.currentGuestAccessToken, guestToken);

        // 2. Unverified email user -> null formal user AND null guest token.
        final unverifiedEmailUser = _makeUser(
          id: 'email-unverified',
          isAnonymous: false,
          provider: 'email',
          email: 'unverified@example.com',
          emailConfirmedAt: null,
        );
        adapter.setSession(
          _makeSession(
            user: unverifiedEmailUser,
            accessToken: 'unverified-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        expect(gateway.currentFormalUser, isNull);
        expect(gateway.currentGuestAccessToken, isNull);

        // 3. Verified email user -> exposed as currentFormalUser.
        final verifiedEmailUser = _makeUser(
          id: 'email-verified',
          isAnonymous: false,
          provider: 'email',
          email: 'verified@example.com',
          emailConfirmedAt: '2026-12-01T11:00:00Z',
        );
        adapter.setSession(
          _makeSession(
            user: verifiedEmailUser,
            accessToken: 'verified-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        expect(gateway.currentFormalUser?.userId, 'email-verified');
        expect(gateway.currentFormalUser?.emailVerified, isTrue);

        // 4. Apple/Google social login without emailConfirmedAt -> exposed as formal user.
        final appleSocialUser = _makeUser(
          id: 'apple-1',
          isAnonymous: false,
          provider: 'apple',
          emailConfirmedAt: null,
        );
        adapter.setSession(
          _makeSession(
            user: appleSocialUser,
            accessToken: 'apple-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        expect(gateway.currentFormalUser?.userId, 'apple-1');
        expect(gateway.currentFormalUser?.isApple, isTrue);
      },
    );

    test(
      'refreshAndGetAccessToken refreshes <2m and never returns expired old token',
      () async {
        final user = _makeUser(
          id: 'u1',
          provider: 'email',
          emailConfirmedAt: '2026-12-01T00:00:00Z',
        );
        final freshJwt = _makeJwt(
          tag: 'fresh-jwt',
          expiresAtSeconds: epochSec(const Duration(minutes: 10)),
        );
        final adapter = _FakeSupabaseAuthAdapter(
          initialUser: user,
          initialSession: _makeSession(
            user: user,
            accessToken: freshJwt,
            expiresAtSeconds: epochSec(const Duration(minutes: 10)),
          ),
        );
        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(googleWebClientId: 'web-id'),
          googleClient: FakeSocialAuthClient(
            provider: SocialAuthProvider.google,
          ),
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          logger: FakeAppLogger(),
          now: () => fixedNow,
        );
        addTearDown(() async {
          await gateway.dispose();
          await adapter.dispose();
        });

        // > 2 minutes remaining: returns cached token without refreshing.
        expect(await gateway.refreshAndGetAccessToken(), freshJwt);
        expect(adapter.refreshCalls, 0);

        // < 2 minutes remaining (90s left) & transient failure: still-valid cached token returned.
        final nearExpiryJwt = _makeJwt(
          tag: 'near-expiry-valid-jwt',
          expiresAtSeconds: epochSec(const Duration(seconds: 90)),
        );
        adapter.setSession(
          _makeSession(
            user: user,
            accessToken: nearExpiryJwt,
            expiresAtSeconds: epochSec(const Duration(seconds: 90)),
          ),
        );
        adapter.onRefreshSession = () => throw const SocketException('offline');
        expect(await gateway.refreshAndGetAccessToken(), nearExpiryJwt);
        expect(adapter.refreshCalls, 1);

        // Already expired & transient network failure: MUST return null (never silent old token).
        adapter.setSession(
          _makeSession(
            user: user,
            accessToken: 'expired-jwt',
            expiresAtSeconds: epochSec(const Duration(seconds: -5)),
          ),
        );
        expect(await gateway.refreshAndGetAccessToken(), isNull);

        // forceRefresh: true failure returns null even if prior token has time left.
        adapter.setSession(
          _makeSession(
            user: user,
            accessToken: 'rejected-jwt',
            expiresAtSeconds: epochSec(const Duration(minutes: 10)),
          ),
        );
        expect(
          await gateway.refreshAndGetAccessToken(forceRefresh: true),
          isNull,
        );

        // Permanent invalid refresh token clears local session.
        adapter.onRefreshSession = () => throw const AuthException(
          'Refresh Token Not Found',
          code: 'refresh_token_not_found',
          statusCode: '400',
        );
        expect(
          await gateway.refreshAndGetAccessToken(forceRefresh: true),
          isNull,
        );
        expect(adapter.signOutScopes, contains(SignOutScope.local));
      },
    );

    test(
      'filters transient stream errors, forwards link failures, and preserves guest token on upgrade',
      () async {
        final adapter = _FakeSupabaseAuthAdapter();
        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(
            googleWebClientId: 'web-id',
            signOutScope: AuthSignOutScope.global,
          ),
          googleClient: FakeSocialAuthClient(
            provider: SocialAuthProvider.google,
          ),
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async {
              final guest = _makeUser(
                id: 'guest-99',
                isAnonymous: true,
                provider: 'anonymous',
              );
              adapter.setSession(
                _makeSession(
                  user: guest,
                  accessToken: 'guest-jwt-99',
                  expiresAtSeconds: epochSec(const Duration(hours: 1)),
                ),
              );
              return guest;
            },
          ),
          logger: FakeAppLogger(),
          now: () => fixedNow,
        );
        addTearDown(() async {
          await gateway.dispose();
          await adapter.dispose();
        });

        final events = <AuthSessionEvent>[];
        final errors = <Object>[];
        final sub = gateway.sessionEvents.listen(
          events.add,
          onError: errors.add,
        );
        addTearDown(sub.cancel);

        // Guest ready.
        final guest = await gateway.ensureGuestSession();
        expect(guest?.userId, 'guest-99');

        // Transient network error on auth stream is filtered out.
        adapter.emitError(const SocketException('offline refresh'));
        await Future<void>.delayed(Duration.zero);
        expect(errors, isEmpty);

        // Email link error is mapped and surfaced.
        adapter.emitError(
          const AuthException(
            'otp_expired: Email link is invalid or has expired',
          ),
        );
        await Future<void>.delayed(Duration.zero);
        expect(errors.single, isA<AuthFailure>());
        expect(
          (errors.single as AuthFailure).kind,
          AuthFailureKind.emailLinkExpired,
        );

        // Upgrading guest -> formal captures guestAccessToken.
        adapter.onSignInWithPassword = (email, password) async {
          final formal = _makeUser(
            id: 'formal-99',
            provider: 'email',
            email: email,
            emailConfirmedAt: '2026-12-01T12:00:00Z',
          );
          final session = _makeSession(
            user: formal,
            accessToken: 'formal-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          );
          adapter.setSession(session, emitEvent: AuthChangeEvent.signedIn);
          return AuthResponse(session: session, user: formal);
        };

        final signInOutcome = await gateway.signInWithPassword(
          email: 'user@example.com',
          password: 'Password1!',
        );
        expect(signInOutcome, isA<AuthAuthenticated>());
        await Future<void>.delayed(Duration.zero);

        final expectedGuestJwt99 = _makeJwt(
          tag: 'guest-jwt-99',
          expiresAtSeconds: epochSec(const Duration(hours: 1)),
        );
        final signedInEvents = events.whereType<AuthSessionSignedIn>().toList();
        expect(signedInEvents.length, 1);
        expect(signedInEvents.single.identity.userId, 'formal-99');
        expect(signedInEvents.single.guestAccessToken, expectedGuestJwt99);
      },
    );

    test(
      'signOut calls Google signOut only for Google identity and honors revokeRemote=false',
      () async {
        final googleUser = _makeUser(id: 'g-1', provider: 'google');
        final adapter = _FakeSupabaseAuthAdapter(
          initialUser: googleUser,
          initialSession: _makeSession(
            user: googleUser,
            accessToken: 'g-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        final googleClient = FakeSocialAuthClient(
          provider: SocialAuthProvider.google,
        );
        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(
            googleWebClientId: 'web-id',
            signOutScope: AuthSignOutScope.global,
          ),
          googleClient: googleClient,
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          now: () => fixedNow,
        );
        addTearDown(() async {
          await gateway.dispose();
          await adapter.dispose();
        });

        // Remote revoke = true for Google user -> calls googleClient.signOut() + SignOutScope.global.
        await gateway.signOut(revokeRemote: true);
        expect(googleClient.signOutCalls, 1);
        expect(adapter.signOutScopes, <SignOutScope>[SignOutScope.global]);

        // Email user with revokeRemote = false (post account deletion) -> skips Google & skips global scope.
        final emailUser = _makeUser(
          id: 'e-1',
          provider: 'email',
          emailConfirmedAt: '2026-12-01T00:00:00Z',
        );
        adapter.setSession(
          _makeSession(
            user: emailUser,
            accessToken: 'e-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
          emitEvent: AuthChangeEvent.signedIn,
        );
        await gateway.signOut(revokeRemote: false);
        expect(googleClient.signOutCalls, 1);
        expect(adapter.signOutScopes, <SignOutScope>[
          SignOutScope.global,
          SignOutScope.local,
        ]);
      },
    );

    test(
      'recovery OTP holds formal session until updatePassword completes',
      () async {
        final adapter = _FakeSupabaseAuthAdapter();
        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(googleWebClientId: 'web-id'),
          googleClient: FakeSocialAuthClient(
            provider: SocialAuthProvider.google,
          ),
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          now: () => fixedNow,
        );
        addTearDown(() async {
          await gateway.dispose();
          await adapter.dispose();
        });

        final events = <AuthSessionEvent>[];
        final sub = gateway.sessionEvents.listen(events.add);
        addTearDown(sub.cancel);

        adapter.onVerifyOtp = (email, token, type) async {
          final user = _makeUser(
            id: 'u-rec',
            provider: 'email',
            email: email,
            emailConfirmedAt: '2026-12-01T00:00:00Z',
          );
          final session = _makeSession(
            user: user,
            accessToken: 'rec-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          );
          adapter.setSession(session, emitEvent: AuthChangeEvent.signedIn);
          return AuthResponse(session: session, user: user);
        };

        final otpOutcome = await gateway.verifyEmailOtp(
          email: 'user@example.com',
          token: '123456',
          kind: EmailOtpKind.recovery,
        );
        expect(otpOutcome, isA<AuthAuthenticated>());
        // Mid-recovery: not yet exposed as formal signed-in user.
        expect(gateway.currentFormalUser, isNull);
        await Future<void>.delayed(Duration.zero);
        expect(events.whereType<AuthPasswordRecovery>().length, 1);
        expect(events.whereType<AuthSessionSignedIn>(), isEmpty);

        await gateway.updatePassword(newPassword: 'NewStrong1!Password');
        await Future<void>.delayed(Duration.zero);
        expect(gateway.currentFormalUser?.userId, 'u-rec');
        expect(events.whereType<AuthSessionSignedIn>().length, 1);
      },
    );

    test(
      'continueWithEmailPassword distinguishes new signup vs existing user wrong password and emits accountSwitched',
      () async {
        final adapter = _FakeSupabaseAuthAdapter();
        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(googleWebClientId: 'web-id'),
          googleClient: FakeSocialAuthClient(
            provider: SocialAuthProvider.google,
          ),
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          now: () => fixedNow,
        );
        addTearDown(() async {
          await gateway.dispose();
          await adapter.dispose();
        });

        final events = <AuthSessionEvent>[];
        final sub = gateway.sessionEvents.listen(events.add);
        addTearDown(sub.cancel);

        // 1. Existing user with wrong password -> signIn fails, signUp returns empty identities -> invalidCredentials.
        adapter.onSignInWithPassword = (email, password) =>
            throw const AuthException(
              'Invalid login credentials',
              code: 'invalid_credentials',
              statusCode: '400',
            );
        adapter.onSignUp = (email, password) async {
          return AuthResponse(
            user: _makeUser(
              id: 'placeholder',
              email: email,
              identities: const <UserIdentity>[],
            ),
          );
        };

        final wrongPwOutcome = await gateway.continueWithEmailPassword(
          email: 'existing@example.com',
          password: 'WrongPassword1!',
        );
        expect(wrongPwOutcome, isA<AuthFailedOutcome>());
        expect(
          (wrongPwOutcome as AuthFailedOutcome).failure.kind,
          AuthFailureKind.invalidCredentials,
        );

        // 2. Brand new user -> signUp returns non-empty identities & unconfirmed -> emailVerificationRequired.
        adapter.onSignUp = (email, password) async {
          return AuthResponse(
            user: _makeUser(
              id: 'new-user',
              email: email,
              identities: const <UserIdentity>[
                UserIdentity(
                  id: 'id-1',
                  userId: 'new-user',
                  identityData: <String, dynamic>{},
                  identityId: 'id-1',
                  provider: 'email',
                  createdAt: '2026-12-01T00:00:00Z',
                  lastSignInAt: '2026-12-01T00:00:00Z',
                ),
              ],
            ),
          );
        };

        final newOutcome = await gateway.continueWithEmailPassword(
          email: 'new@example.com',
          password: 'StrongPassword1!',
        );
        expect(newOutcome, isA<AuthEmailVerificationRequired>());
        expect(
          (newOutcome as AuthEmailVerificationRequired).pending?.email,
          'new@example.com',
        );

        // 3. External deep-link switching formal account A -> formal account B emits accountSwitched.
        final userA = _makeUser(
          id: 'user-a',
          provider: 'email',
          emailConfirmedAt: '2026-12-01T00:00:00Z',
        );
        final userB = _makeUser(
          id: 'user-b',
          provider: 'email',
          emailConfirmedAt: '2026-12-01T00:00:00Z',
        );
        adapter.setSession(
          _makeSession(
            user: userA,
            accessToken: 'jwt-a',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
          emitEvent: AuthChangeEvent.signedIn,
        );
        adapter.setSession(
          _makeSession(
            user: userB,
            accessToken: 'jwt-b',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
          emitEvent: AuthChangeEvent.signedIn,
        );
        await Future<void>.delayed(Duration.zero);

        final switched = events.whereType<AuthAccountSwitched>().single;
        expect(switched.previous.userId, 'user-a');
        expect(switched.next.userId, 'user-b');
      },
    );

    test(
      'signOut returns within 100ms, clears formal user, and emits signedOut immediately when Google and adapter signOut hang',
      () async {
        final googleUser = _makeUser(id: 'g-hang', provider: 'google');
        final adapter = _FakeSupabaseAuthAdapter(
          initialUser: googleUser,
          initialSession: _makeSession(
            user: googleUser,
            accessToken: 'g-hang-jwt',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        final adapterSignOutCompleter = Completer<void>();
        adapter.onSignOut = (_) => adapterSignOutCompleter.future;

        final googleSignOutCompleter = Completer<void>();
        final googleClient = _HangingSocialAuthClient(
          provider: SocialAuthProvider.google,
          onSignOut: () => googleSignOutCompleter.future,
        );

        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(
            googleWebClientId: 'web-id',
            signOutScope: AuthSignOutScope.global,
            googleSignOutTimeout: Duration(seconds: 4),
            remoteSignOutTimeout: Duration(seconds: 4),
          ),
          googleClient: googleClient,
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          logger: FakeAppLogger(),
          now: () => fixedNow,
        );
        addTearDown(() async {
          if (!googleSignOutCompleter.isCompleted) {
            googleSignOutCompleter.complete();
          }
          if (!adapterSignOutCompleter.isCompleted) {
            adapterSignOutCompleter.complete();
          }
          await gateway.dispose();
          await adapter.dispose();
        });

        final events = <AuthSessionEvent>[];
        final sub = gateway.sessionEvents.listen(events.add);
        addTearDown(sub.cancel);

        final stopwatch = Stopwatch()..start();
        await gateway
            .signOut(revokeRemote: true)
            .timeout(const Duration(milliseconds: 100));
        stopwatch.stop();

        expect(stopwatch.elapsedMilliseconds, lessThan(100));
        expect(gateway.currentFormalUser, isNull);
        expect(googleClient.signOutCalls, 1);
        expect(adapter.signOutScopes, <SignOutScope>[SignOutScope.global]);

        await Future<void>.delayed(Duration.zero);
        final signedOutEvents = events
            .whereType<AuthSessionSignedOut>()
            .toList();
        expect(signedOutEvents.length, 1);
        expect(signedOutEvents.single.previousUserId, 'g-hang');
      },
    );

    test(
      'background remote signOut timeout or error after signing into account B never clears account B session',
      () async {
        final userA = _makeUser(
          id: 'user-a',
          provider: 'email',
          emailConfirmedAt: '2026-12-01T00:00:00Z',
        );
        final userB = _makeUser(
          id: 'user-b',
          provider: 'email',
          emailConfirmedAt: '2026-12-01T00:00:00Z',
        );
        final adapter = _FakeSupabaseAuthAdapter(
          initialUser: userA,
          initialSession: _makeSession(
            user: userA,
            accessToken: 'jwt-a',
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          ),
        );
        final remoteCompleter = Completer<void>();
        adapter.onSignOut = (_) => remoteCompleter.future;

        final gateway = SupabaseAuthGateway.withAdapter(
          adapter: adapter,
          config: const AppAuthConfig(
            googleWebClientId: 'web-id',
            signOutScope: AuthSignOutScope.global,
            remoteSignOutTimeout: Duration(milliseconds: 25),
          ),
          googleClient: FakeSocialAuthClient(
            provider: SocialAuthProvider.google,
          ),
          appleClient: FakeSocialAuthClient(provider: SocialAuthProvider.apple),
          guestBootstrap: SupabaseGuestBootstrap.custom(
            readCurrentUser: () => adapter.currentUser,
            signInAnonymously: () async => null,
          ),
          logger: FakeAppLogger(),
          now: () => fixedNow,
        );
        addTearDown(() async {
          if (!remoteCompleter.isCompleted) {
            remoteCompleter.complete();
          }
          await gateway.dispose();
          await adapter.dispose();
        });

        final events = <AuthSessionEvent>[];
        final sub = gateway.sessionEvents.listen(events.add);
        addTearDown(sub.cancel);

        // 1. Account A signs out; remote revocation hangs in background.
        await gateway
            .signOut(revokeRemote: true)
            .timeout(const Duration(milliseconds: 100));
        expect(gateway.currentFormalUser, isNull);
        expect(adapter.signOutScopes, <SignOutScope>[SignOutScope.global]);

        // 2. User immediately signs into Account B before Account A's remote call finishes/times out.
        final jwtB = _makeJwt(
          tag: 'jwt-b',
          expiresAtSeconds: epochSec(const Duration(hours: 1)),
        );
        adapter.onSignInWithPassword = (email, password) async {
          final sessionB = _makeSession(
            user: userB,
            accessToken: jwtB,
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          );
          adapter.setSession(sessionB, emitEvent: AuthChangeEvent.signedIn);
          return AuthResponse(session: sessionB, user: userB);
        };
        final signInB = await gateway.signInWithPassword(
          email: 'b@example.com',
          password: 'Password1!',
        );
        expect(signInB, isA<AuthAuthenticated>());
        await Future<void>.delayed(Duration.zero);
        events.clear();

        // 3. Wait past remoteSignOutTimeout -> background timeout must NOT call _clearLocalSessionOnly or disturb Account B.
        await Future<void>.delayed(const Duration(milliseconds: 60));

        expect(adapter.signOutScopes, <SignOutScope>[SignOutScope.global]);
        expect(gateway.currentFormalUser?.userId, 'user-b');
        expect(await gateway.refreshAndGetAccessToken(), jwtB);
        expect(events.whereType<AuthSessionSignedOut>(), isEmpty);

        // 4. Even if another signOut's remote Future fails asynchronously with an error after B logs in, B stays intact.
        final errorCompleter = Completer<void>();
        adapter.onSignOut = (_) => errorCompleter.future;
        await gateway.signOut(revokeRemote: true);
        final jwtB2 = _makeJwt(
          tag: 'jwt-b2',
          expiresAtSeconds: epochSec(const Duration(hours: 1)),
        );
        adapter.onSignInWithPassword = (email, password) async {
          final sessionB2 = _makeSession(
            user: userB,
            accessToken: jwtB2,
            expiresAtSeconds: epochSec(const Duration(hours: 1)),
          );
          adapter.setSession(sessionB2, emitEvent: AuthChangeEvent.signedIn);
          return AuthResponse(session: sessionB2, user: userB);
        };
        await gateway.signInWithPassword(
          email: 'b@example.com',
          password: 'Password1!',
        );
        await Future<void>.delayed(Duration.zero);
        events.clear();

        errorCompleter.completeError(
          const SocketException('remote signOut failed'),
        );
        await Future<void>.delayed(const Duration(milliseconds: 20));

        expect(adapter.signOutScopes, <SignOutScope>[
          SignOutScope.global,
          SignOutScope.global,
        ]);
        expect(gateway.currentFormalUser?.userId, 'user-b');
        expect(await gateway.refreshAndGetAccessToken(), jwtB2);
        expect(events.whereType<AuthSessionSignedOut>(), isEmpty);
      },
    );
  });
}

class _HangingSocialAuthClient implements SocialAuthClient {
  _HangingSocialAuthClient({required this.provider, required this.onSignOut});

  @override
  final SocialAuthProvider provider;
  final Future<void> Function() onSignOut;
  int signOutCalls = 0;

  @override
  Future<bool> isSupported() async => true;

  @override
  Future<AuthOutcome> signIn() async => const AuthOutcome.cancelled();

  @override
  Future<void> signOut() {
    signOutCalls++;
    return onSignOut();
  }
}
