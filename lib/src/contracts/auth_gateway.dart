import '../models/auth_identity.dart';
import '../models/auth_outcome.dart';
import '../models/auth_session_event.dart';

/// OTP verification purpose.
enum EmailOtpKind {
  /// Initial signup confirmation OTP (`{{ .Token }}`).
  signup,

  /// Password reset recovery OTP.
  recovery,

  /// Email address change confirmation OTP.
  emailChange,
}

/// Unified authentication gateway contract.
///
/// Implementations wrap vendor SDKs (e.g. an app-initialized `SupabaseClient`)
/// and expose only SDK-free domain types.
abstract interface class AuthGateway {
  /// Broadcast stream of normalized session lifecycle transitions.
  Stream<AuthSessionEvent> get sessionEvents;

  /// Current verified non-anonymous user, or `null` if signed out, anonymous,
  /// unverified (when verification is required), or mid-recovery.
  AuthIdentity? get currentFormalUser;

  /// Active anonymous guest access token, or `null` if no guest session exists.
  String? get currentGuestAccessToken;

  /// Ensures an anonymous guest session exists using single-flight locking.
  ///
  /// Returns `null` if guest sessions are disabled, a formal/unverified user is
  /// currently active, or the anonymous sign-in fails.
  Future<AuthIdentity?> ensureGuestSession();

  /// Returns a valid access token, proactively refreshing when within the
  /// configured leeway (default 2 minutes) or when [forceRefresh] is `true`.
  ///
  /// Never silently returns an expired token if refresh fails.
  Future<String?> refreshAndGetAccessToken({bool forceRefresh = false});

  /// Signs in an existing account with email and password.
  Future<AuthOutcome> signInWithPassword({
    required String email,
    required String password,
  });

  /// Registers a new account with email and password.
  Future<AuthOutcome> signUpWithPassword({
    required String email,
    required String password,
  });

  /// Unified email/password entry: attempts sign-in first, falling back to
  /// sign-up when the account does not exist yet.
  Future<AuthOutcome> continueWithEmailPassword({
    required String email,
    required String password,
  });

  /// Verifies an email OTP token for signup, password recovery, or email change.
  Future<AuthOutcome> verifyEmailOtp({
    required String email,
    required String token,
    required EmailOtpKind kind,
  });

  /// Resends the signup verification email / OTP.
  Future<void> resendVerificationEmail({required String email});

  /// Sends a password reset email / recovery OTP.
  Future<void> sendPasswordResetEmail({required String email});

  /// Updates the current user's password (including finalizing password recovery).
  Future<void> updatePassword({required String newPassword});

  /// Starts native Google sign-in.
  Future<AuthOutcome> signInWithGoogle();

  /// Starts Apple sign-in (native on iOS, external browser OAuth elsewhere).
  Future<AuthOutcome> signInWithApple();

  /// Signs out the current session.
  ///
  /// When [revokeRemote] is `false`, only local session state is cleared (used
  /// after [AccountDeletionGateway.deleteAccount] succeeds).
  Future<void> signOut({bool revokeRemote = true});
}
