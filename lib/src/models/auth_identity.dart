import 'package:flutter/foundation.dart';

/// Unified authentication identity model independent of vendor SDK types.
@immutable
class AuthIdentity {
  /// Creates an [AuthIdentity].
  const AuthIdentity({
    required this.userId,
    required this.isAnonymous,
    required this.emailVerified,
    required this.provider,
    this.email,
    this.displayName,
    this.avatarUrl,
    this.createdAt,
  });

  /// Stable backend account identifier (e.g. Supabase user UUID).
  final String userId;

  /// Whether this identity represents an anonymous guest session.
  final bool isAnonymous;

  /// Whether the email or external identity provider has verified ownership.
  final bool emailVerified;

  /// Normalized provider name such as `'email'`, `'google'`, `'apple'`, or `'anonymous'`.
  final String provider;

  /// Optional email address associated with the account.
  final String? email;

  /// Optional display name from user metadata.
  final String? displayName;

  /// Optional `http(s)` avatar URL from user metadata.
  final String? avatarUrl;

  /// Optional account creation timestamp.
  final DateTime? createdAt;

  /// Whether this identity is a verified formal (non-anonymous) user.
  bool get isFormal => !isAnonymous && emailVerified;

  /// Whether this identity authenticated through Google.
  bool get isGoogle {
    final normalized = provider.toLowerCase();
    return normalized == 'google' || normalized == 'google.com';
  }

  /// Whether this identity authenticated through Apple.
  bool get isApple {
    final normalized = provider.toLowerCase();
    return normalized == 'apple' || normalized == 'apple.com';
  }

  /// Whether this identity authenticated through email/password or OTP.
  bool get isEmail {
    final normalized = provider.toLowerCase();
    return normalized == 'email' || normalized == 'password';
  }

  /// Returns a copy with selectively updated fields.
  AuthIdentity copyWith({
    String? userId,
    bool? isAnonymous,
    bool? emailVerified,
    String? provider,
    String? email,
    String? displayName,
    String? avatarUrl,
    DateTime? createdAt,
  }) {
    return AuthIdentity(
      userId: userId ?? this.userId,
      isAnonymous: isAnonymous ?? this.isAnonymous,
      emailVerified: emailVerified ?? this.emailVerified,
      provider: provider ?? this.provider,
      email: email ?? this.email,
      displayName: displayName ?? this.displayName,
      avatarUrl: avatarUrl ?? this.avatarUrl,
      createdAt: createdAt ?? this.createdAt,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthIdentity &&
        other.userId == userId &&
        other.isAnonymous == isAnonymous &&
        other.emailVerified == emailVerified &&
        other.provider == provider &&
        other.email == email &&
        other.displayName == displayName &&
        other.avatarUrl == avatarUrl &&
        other.createdAt == createdAt;
  }

  @override
  int get hashCode => Object.hash(
    userId,
    isAnonymous,
    emailVerified,
    provider,
    email,
    displayName,
    avatarUrl,
    createdAt,
  );

  @override
  String toString() =>
      'AuthIdentity(userId: $userId, provider: $provider, '
      'isAnonymous: $isAnonymous, emailVerified: $emailVerified)';
}
