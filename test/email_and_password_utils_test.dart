import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('suggestEmails', () {
    test(
      'returns empty for missing @, empty local, or domain containing dot',
      () {
        expect(suggestEmails(''), isEmpty);
        expect(suggestEmails('alice'), isEmpty);
        expect(suggestEmails('@gm'), isEmpty);
        expect(suggestEmails('alice@gmail.com'), isEmpty);
        expect(suggestEmails('alice@custom.org'), isEmpty);
      },
    );

    test('suggests top domain immediately after @ and filters by prefix', () {
      expect(suggestEmails('alice@'), <String>['alice@gmail.com']);
      expect(suggestEmails('alice@gm'), <String>[
        'alice@gmail.com',
        'alice@gmx.com',
        'alice@gmx.net',
      ]);
      expect(suggestEmails('  alice@IC  '), <String>['alice@icloud.com']);
      expect(suggestTopEmail('bob@out'), 'bob@outlook.com');
      expect(suggestTopEmail('bob'), isNull);
    });
  });

  group('evaluatePasswordIssues', () {
    test('reports all unsatisfied rules accurately', () {
      expect(
        evaluatePasswordIssues('abc'),
        equals(<PasswordIssue>[
          PasswordIssue.tooShort,
          PasswordIssue.missingUppercase,
          PasswordIssue.missingDigit,
          PasswordIssue.missingSpecial,
        ]),
      );
      expect(isPasswordStrong('Abcdef1!'), isTrue);
      expect(isPasswordStrong(''), isFalse);
    });

    test('does not trim leading or trailing whitespace', () {
      // ' Ab1!23 ' has length 8 and contains upper, lower, digit, special.
      expect(evaluatePasswordIssues(' Ab1!23 '), isEmpty);
      expect(isPasswordStrong(' Ab1!23 '), isTrue);

      // '  Ab1! ' has length 7 -> still tooShort if not trimmed, wait: 7 < 8.
      expect(
        evaluatePasswordIssues('  Ab1! '),
        equals(<PasswordIssue>[PasswordIssue.tooShort]),
      );
    });

    test(
      'does not count non-ASCII or emoji characters as ASCII special symbols',
      () {
        expect(
          evaluatePasswordIssues('Abcdef1中'),
          equals(<PasswordIssue>[PasswordIssue.missingSpecial]),
        );
        expect(
          evaluatePasswordIssues('Abcdef1😀'),
          equals(<PasswordIssue>[PasswordIssue.missingSpecial]),
        );
      },
    );
  });

  group('matchEmailLinkFailure', () {
    test('matches otp_expired and bad_code_verifier variants', () {
      final expired = matchEmailLinkFailure(
        Exception(
          'AuthException: otp_expired: Email link is invalid or has expired',
        ),
      );
      expect(expired?.kind, AuthFailureKind.emailLinkExpired);

      final mismatch = matchEmailLinkFailure(
        Exception(
          'bad_code_verifier: both auth code and code verifier should be non-empty',
        ),
      );
      expect(mismatch?.kind, AuthFailureKind.emailLinkMismatch);

      expect(matchEmailLinkFailure(Exception('random error')), isNull);
    });
  });

  group('PendingEmailVerification', () {
    test('stores only email and expiration with zero password state', () {
      final now = DateTime.utc(2026, 12, 1, 10, 0);
      final pending = PendingEmailVerification(
        email: 'user@example.com',
        expiresAt: now.add(const Duration(minutes: 30)),
      );

      expect(pending.email, 'user@example.com');
      expect(pending.isExpired(now), isFalse);
      expect(pending.remaining(now), const Duration(minutes: 30));
      expect(pending.isExpired(now.add(const Duration(minutes: 30))), isTrue);
      expect(
        pending.remaining(now.add(const Duration(minutes: 40))),
        Duration.zero,
      );
    });
  });
}
