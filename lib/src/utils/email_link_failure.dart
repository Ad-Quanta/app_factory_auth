import '../models/auth_failure.dart';

/// Identifies `otp_expired` and `bad_code_verifier` failures emitted from
/// Supabase Auth deep-link / PKCE callbacks.
///
/// Returns `null` when [error] is not a recognized email-link failure.
AuthFailure? matchEmailLinkFailure(Object error) {
  if (error is AuthFailure) {
    return switch (error.kind) {
      AuthFailureKind.emailLinkExpired ||
      AuthFailureKind.emailLinkMismatch => error,
      _ => null,
    };
  }
  final raw = error.toString().toLowerCase();
  if (raw.contains('otp_expired') ||
      raw.contains('email link is invalid or has expired')) {
    return const AuthFailure(
      kind: AuthFailureKind.emailLinkExpired,
      code: 'EMAIL_LINK_EXPIRED',
      message: 'This email link is invalid or has expired.',
    );
  }
  if (raw.contains('bad_code_verifier') ||
      raw.contains('code challenge does not match') ||
      raw.contains('code verifier could not be found')) {
    return const AuthFailure(
      kind: AuthFailureKind.emailLinkMismatch,
      code: 'EMAIL_LINK_MISMATCH',
      message: 'This email link does not match this device.',
    );
  }
  return null;
}
