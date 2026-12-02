import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart'
    show MissingPluginException, PlatformException;
import 'package:http/http.dart' show ClientException;
import 'package:supabase_flutter/supabase_flutter.dart';

import '../models/auth_failure.dart';
import '../models/auth_identity.dart';
import 'email_link_failure.dart';

/// Returns `true` when [error] looks like a transient network/connectivity issue.
bool isAuthNetworkError(Object? error) {
  if (error == null) return false;
  if (error is SocketException ||
      error is HttpException ||
      error is HandshakeException ||
      error is TlsException ||
      error is TimeoutException ||
      error is ClientException ||
      error is AuthRetryableFetchException) {
    return true;
  }
  final typeName = error.runtimeType.toString().toLowerCase();
  if (typeName.contains('retryablefetch') ||
      typeName.contains('socketexception') ||
      typeName.contains('clientexception') ||
      typeName.contains('timeoutexception')) {
    return true;
  }
  final raw = error.toString().toLowerCase();
  return raw.contains('connection refused') ||
      raw.contains('failed host lookup') ||
      raw.contains('network is unreachable') ||
      raw.contains('connection reset') ||
      raw.contains('connection closed') ||
      raw.contains('connection timed out') ||
      raw.contains('timed out') ||
      raw.contains('timeout') ||
      raw.contains('socketexception') ||
      raw.contains('handshake') ||
      raw.contains('clientexception') ||
      raw.contains('network_error') ||
      raw.contains('networkerror') ||
      raw.contains('apiexception: 7');
}

/// Returns `true` when [error] indicates the persisted refresh token or user
/// session is permanently invalid and should be cleared locally.
bool isPermanentSessionInvalidError(Object? error) {
  if (error == null) return false;
  if (error is AuthSessionMissingException) return true;
  if (error is AuthException) {
    final code = error.code?.toLowerCase() ?? '';
    if (code == 'refresh_token_not_found' ||
        code == 'refresh_token_already_used' ||
        code == 'session_not_found' ||
        code == 'session_expired' ||
        code == 'user_not_found' ||
        code == 'user_banned' ||
        code == 'user_disabled' ||
        code == 'bad_jwt') {
      return true;
    }
    final status = int.tryParse(error.statusCode ?? '');
    if (status == 401 || status == 403) return true;
  }
  final raw = error.toString().toLowerCase();
  return raw.contains('refresh_token_not_found') ||
      raw.contains('invalid refresh token') ||
      raw.contains('refresh token not found') ||
      raw.contains('session_not_found') ||
      raw.contains('session_expired') ||
      raw.contains('user_not_found') ||
      raw.contains('user not found') ||
      raw.contains('user does not exist');
}

/// Returns `true` when a Supabase `getUser()` / refresh response indicates the
/// account no longer exists on the server.
bool isAuthUserGoneError(Object? error) {
  if (error == null) return false;
  if (error is AuthException) {
    final code = error.code?.toLowerCase() ?? '';
    if (code == 'user_not_found' ||
        code == 'session_not_found' ||
        code == 'refresh_token_not_found') {
      return true;
    }
    final status = int.tryParse(error.statusCode ?? '');
    if (status == 401 || status == 403 || status == 404) return true;
  }
  final text = error.toString().toLowerCase();
  return text.contains('user not found') ||
      text.contains('user_not_found') ||
      text.contains('user does not exist') ||
      text.contains('invalid user') ||
      text.contains('no user') ||
      text.contains('session_not_found') ||
      text.contains('refresh_token_not_found');
}

/// Maps SDK/platform/network exceptions into a safe [AuthFailure].
AuthFailure mapAuthException(Object error) {
  if (error is AuthFailure) return error;

  final linkFailure = matchEmailLinkFailure(error);
  if (linkFailure != null) return linkFailure;

  if (error is TimeoutException) {
    return const AuthFailure(
      kind: AuthFailureKind.timeout,
      code: 'AUTH_TIMEOUT',
      message: 'Authentication request timed out.',
    );
  }
  if (isAuthNetworkError(error)) {
    return const AuthFailure(
      kind: AuthFailureKind.network,
      code: 'AUTH_NETWORK_ERROR',
      message: 'Check your connection and try again.',
    );
  }
  if (error is MissingPluginException) {
    return const AuthFailure(
      kind: AuthFailureKind.unsupported,
      code: 'AUTH_UNSUPPORTED',
      message: 'Sign-in service is unavailable on this device.',
    );
  }
  if (error is PlatformException) {
    return _mapPlatformException(error);
  }
  if (error is AuthException) {
    return _mapGoTrueAuthException(error);
  }
  return const AuthFailure(
    kind: AuthFailureKind.unknown,
    code: 'AUTH_REQUEST_FAILED',
    message: 'We could not complete that request. Please try again.',
  );
}

AuthFailure _mapGoTrueAuthException(AuthException error) {
  final code = error.code?.toLowerCase() ?? '';
  final message = error.message.toLowerCase();
  final status = int.tryParse(error.statusCode ?? '');

  if (code == 'email_not_confirmed' ||
      message.contains('email not confirmed')) {
    return AuthFailure(
      kind: AuthFailureKind.emailNotConfirmed,
      code: 'EMAIL_NOT_CONFIRMED',
      message: 'Please verify your email address before signing in.',
      statusCode: status,
    );
  }

  if (code == 'invalid_credentials' ||
      code == 'user_not_found' ||
      message.contains('invalid login credentials')) {
    return AuthFailure(
      kind: AuthFailureKind.invalidCredentials,
      code: 'INVALID_CREDENTIALS',
      message: 'Email or password is incorrect.',
      statusCode: status,
    );
  }

  if (code == 'user_already_exists' ||
      code == 'email_exists' ||
      message.contains('user already registered') ||
      message.contains('email already exists') ||
      message.contains('already registered')) {
    return AuthFailure(
      kind: AuthFailureKind.accountExists,
      code: 'ACCOUNT_EXISTS',
      message: 'An account already exists for this email.',
      statusCode: status,
    );
  }

  if (code == 'weak_password' ||
      code == 'invalid_password' ||
      message.contains('password should be at least')) {
    return AuthFailure(
      kind: AuthFailureKind.weakPassword,
      code: 'WEAK_PASSWORD',
      message: 'Choose a stronger password and try again.',
      statusCode: status,
    );
  }

  if (status == 429 ||
      code.contains('rate_limit') ||
      code == 'too_many_requests' ||
      code == 'over_request_rate_limit' ||
      code == 'over_email_send_rate_limit' ||
      message.contains('rate limit')) {
    return AuthFailure(
      kind: AuthFailureKind.rateLimited,
      code: 'AUTH_RATE_LIMITED',
      message: 'Too many attempts. Please wait and try again.',
      statusCode: status,
    );
  }

  if (code == 'otp_expired' ||
      code == 'otp_disabled' ||
      message.contains('token has expired') ||
      message.contains('token has expired or is invalid')) {
    return AuthFailure(
      kind: AuthFailureKind.emailLinkExpired,
      code: 'OTP_INVALID_OR_EXPIRED',
      message: 'Verification code is invalid or has expired.',
      statusCode: status,
    );
  }

  if (code == 'provider_disabled' ||
      code == 'signup_disabled' ||
      code == 'email_provider_disabled' ||
      code == 'oauth_provider_not_supported' ||
      code == 'unexpected_audience' ||
      code == 'bad_oauth_state' ||
      code == 'bad_oauth_callback' ||
      message.contains('unacceptable audience') ||
      message.contains('audience') ||
      message.contains('invalid client') ||
      message.contains('unauthorized_client')) {
    return AuthFailure(
      kind: AuthFailureKind.configuration,
      code: 'AUTH_CONFIGURATION_ERROR',
      message: 'Authentication provider configuration error.',
      statusCode: status,
    );
  }

  if (code == 'bad_jwt' ||
      code == 'invalid_otp' ||
      code == 'bad_code' ||
      message.contains('token is invalid') ||
      message.contains('invalid token')) {
    return AuthFailure(
      kind: AuthFailureKind.invalidCredentials,
      code: 'INVALID_TOKEN_OR_OTP',
      message: 'Verification code or token is invalid.',
      statusCode: status,
    );
  }

  if (status == 401) {
    return AuthFailure(
      kind: AuthFailureKind.unauthorized,
      code: 'UNAUTHORIZED',
      message: 'Authentication required.',
      statusCode: status,
    );
  }
  if (status == 403) {
    return AuthFailure(
      kind: AuthFailureKind.forbidden,
      code: 'FORBIDDEN',
      message: 'Access denied.',
      statusCode: status,
    );
  }

  return AuthFailure(
    kind: AuthFailureKind.unknown,
    code: 'AUTH_REQUEST_FAILED',
    message: 'We could not complete that request. Please try again.',
    statusCode: status,
  );
}

AuthFailure _mapPlatformException(PlatformException error) {
  final raw = '${error.code} ${error.message ?? ''} ${error.details ?? ''}'
      .toLowerCase();
  if (error.code == 'sign_in_canceled' ||
      raw.contains('12501') ||
      raw.contains('canceled') ||
      raw.contains('cancelled')) {
    return const AuthFailure(
      kind: AuthFailureKind.cancelled,
      code: 'AUTH_CANCELLED',
      message: 'Sign-in operation was cancelled.',
    );
  }
  if (raw.contains(': 7') || raw.contains('network_error')) {
    return const AuthFailure(
      kind: AuthFailureKind.network,
      code: 'AUTH_NETWORK_ERROR',
      message: 'Check your connection and try again.',
    );
  }
  if (raw.contains(': 10') ||
      raw.contains('developer_error') ||
      raw.contains('configuration')) {
    return const AuthFailure(
      kind: AuthFailureKind.configuration,
      code: 'AUTH_CONFIGURATION_ERROR',
      message: 'Authentication configuration error.',
    );
  }
  if (raw.contains(': 8') ||
      raw.contains('internal_error') ||
      raw.contains('unsupported') ||
      raw.contains('uiunavailable')) {
    return const AuthFailure(
      kind: AuthFailureKind.unsupported,
      code: 'AUTH_UNSUPPORTED',
      message: 'Sign-in service is unavailable on this device.',
    );
  }
  return const AuthFailure(
    kind: AuthFailureKind.unknown,
    code: 'AUTH_REQUEST_FAILED',
    message: 'We could not complete that request. Please try again.',
  );
}

/// Decodes unverified JWT payload claims for diagnostics / expiry inspection.
///
/// Never used as a security trust decision.
Map<String, dynamic>? readUnverifiedJwtClaims(String jwt) {
  final parts = jwt.split('.');
  if (parts.length < 2) return null;
  try {
    final payload = utf8.decode(
      base64Url.decode(base64Url.normalize(parts[1])),
    );
    final decoded = jsonDecode(payload);
    return decoded is Map<String, dynamic> ? decoded : null;
  } catch (_) {
    return null;
  }
}

/// Returns `true` when [user] is linked to a verified social identity provider
/// (Google or Apple).
bool hasVerifiedSocialProvider(User user) {
  final identities = user.identities;
  if (identities != null) {
    for (final identity in identities) {
      final p = identity.provider.toLowerCase();
      if (p == 'google' ||
          p == 'google.com' ||
          p == 'apple' ||
          p == 'apple.com') {
        return true;
      }
    }
  }
  final metaProvider = user.appMetadata['provider']?.toString().toLowerCase();
  if (metaProvider == 'google' ||
      metaProvider == 'google.com' ||
      metaProvider == 'apple' ||
      metaProvider == 'apple.com') {
    return true;
  }
  final metaProviders = user.appMetadata['providers'];
  if (metaProviders is List) {
    for (final item in metaProviders) {
      final p = item?.toString().toLowerCase();
      if (p == 'google' ||
          p == 'google.com' ||
          p == 'apple' ||
          p == 'apple.com') {
        return true;
      }
    }
  }
  return false;
}

/// Returns `true` when [user] belongs to a Google identity.
bool isGoogleSupabaseUser(User? user) {
  if (user == null) return false;
  final identities = user.identities;
  if (identities != null && identities.isNotEmpty) {
    for (final identity in identities) {
      final p = identity.provider.toLowerCase();
      if (p == 'google' || p == 'google.com') return true;
    }
  }
  final metaProvider = user.appMetadata['provider']?.toString().toLowerCase();
  return metaProvider == 'google' || metaProvider == 'google.com';
}

/// Returns `true` when [user] may be exposed as [AuthGateway.currentFormalUser].
///
/// Anonymous users are never formal. Social logins (Google/Apple) are verified
/// by their provider. Email/password accounts must have `emailConfirmedAt != null`
/// when [requireEmailVerification] is `true`.
bool isFormalVerifiedUser(User user, {required bool requireEmailVerification}) {
  if (user.isAnonymous) return false;
  if (user.emailConfirmedAt != null) return true;
  if (hasVerifiedSocialProvider(user)) return true;
  return !requireEmailVerification;
}

/// Maps a Supabase [User] to an [AuthIdentity].
AuthIdentity mapSupabaseUserToIdentity(
  User user, {
  String fallbackProvider = 'email',
}) {
  final provider = _resolveProviderName(
    user,
    fallbackProvider: fallbackProvider,
  );
  final verified = user.isAnonymous
      ? false
      : (user.emailConfirmedAt != null || hasVerifiedSocialProvider(user));

  final metadata = user.userMetadata;
  final displayName = _extractDisplayName(metadata, user.identities);
  final avatarUrl = _extractAvatarUrl(metadata, user.identities);

  return AuthIdentity(
    userId: user.id,
    isAnonymous: user.isAnonymous,
    emailVerified: verified,
    provider: provider,
    email: user.email?.trim().toLowerCase(),
    displayName: displayName,
    avatarUrl: avatarUrl,
    createdAt: DateTime.tryParse(user.createdAt),
  );
}

String _resolveProviderName(User user, {required String fallbackProvider}) {
  if (user.isAnonymous) return 'anonymous';
  final identities = user.identities;
  if (identities != null) {
    for (final identity in identities) {
      final p = identity.provider.toLowerCase();
      if (p != 'anonymous' && p.isNotEmpty) {
        return _normalizeProvider(p);
      }
    }
  }
  final meta = user.appMetadata['provider']?.toString();
  if (meta != null && meta.trim().isNotEmpty) {
    return _normalizeProvider(meta);
  }
  return _normalizeProvider(fallbackProvider);
}

String _normalizeProvider(String raw) {
  final lower = raw.trim().toLowerCase();
  return switch (lower) {
    'google' || 'google.com' => 'google',
    'apple' || 'apple.com' => 'apple',
    'email' || 'password' => 'email',
    'anonymous' => 'anonymous',
    _ => lower,
  };
}

String? _extractDisplayName(
  Map<String, dynamic>? userMetadata,
  List<UserIdentity>? identities,
) {
  String? readFromMap(Map<String, dynamic>? map) {
    if (map == null) return null;
    final raw = (map['full_name'] ?? map['name'] ?? map['display_name'])
        ?.toString()
        .trim();
    return (raw == null || raw.isEmpty) ? null : raw;
  }

  final direct = readFromMap(userMetadata);
  if (direct != null) return direct;
  if (identities != null) {
    for (final identity in identities) {
      final found = readFromMap(identity.identityData);
      if (found != null) return found;
    }
  }
  return null;
}

String? _extractAvatarUrl(
  Map<String, dynamic>? userMetadata,
  List<UserIdentity>? identities,
) {
  String? readFromMap(Map<String, dynamic>? map) {
    if (map == null) return null;
    final raw = (map['picture'] ?? map['avatar_url'] ?? map['avatarUrl'])
        ?.toString()
        .trim();
    if (raw == null || !raw.startsWith('http')) return null;
    return raw;
  }

  final direct = readFromMap(userMetadata);
  if (direct != null) return direct;
  if (identities != null) {
    for (final identity in identities) {
      final found = readFromMap(identity.identityData);
      if (found != null) return found;
    }
  }
  return null;
}
