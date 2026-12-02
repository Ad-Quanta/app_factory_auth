/// Minimum password length aligned with Supabase password requirements.
const int defaultPasswordMinimumLength = 8;

/// Explicit ASCII special character whitelist matching Supabase defaults
/// (avoids false positives on non-ASCII letters or emoji).
const String _specialCharacters = r'''!@#$%^&*()_+-=[]{}|;':",./<>?`~\\''';

/// Validation issues when evaluating password strength.
enum PasswordIssue {
  tooShort,
  missingUppercase,
  missingLowercase,
  missingDigit,
  missingSpecial,
}

/// Evaluates [password] against password strength rules and returns every
/// unsatisfied requirement.
///
/// Intentionally does **not** call `.trim()` on [password]: leading and trailing
/// whitespace characters are preserved as part of the user's actual secret.
List<PasswordIssue> evaluatePasswordIssues(
  String password, {
  int minLength = defaultPasswordMinimumLength,
}) {
  final issues = <PasswordIssue>[];
  if (password.length < minLength) {
    issues.add(PasswordIssue.tooShort);
  }
  if (!password.contains(RegExp(r'[A-Z]'))) {
    issues.add(PasswordIssue.missingUppercase);
  }
  if (!password.contains(RegExp(r'[a-z]'))) {
    issues.add(PasswordIssue.missingLowercase);
  }
  if (!password.contains(RegExp(r'[0-9]'))) {
    issues.add(PasswordIssue.missingDigit);
  }
  if (!password.split('').any(_specialCharacters.contains)) {
    issues.add(PasswordIssue.missingSpecial);
  }
  return issues;
}

/// Returns `true` when [password] is non-empty and satisfies all rules.
bool isPasswordStrong(
  String password, {
  int minLength = defaultPasswordMinimumLength,
}) =>
    password.isNotEmpty &&
    evaluatePasswordIssues(password, minLength: minLength).isEmpty;
