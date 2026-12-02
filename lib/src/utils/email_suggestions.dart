/// Default candidate email domains ordered by priority.
const List<String> defaultEmailDomainSuggestions = <String>[
  'gmail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'icloud.com',
  'me.com',
  'yahoo.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'gmx.com',
  'gmx.net',
  'mail.com',
  'yandex.com',
  'zoho.com',
  'fastmail.com',
  'tuta.com',
  'qq.com',
  '163.com',
  '126.com',
];

/// Default maximum number of email autocomplete suggestions.
const int defaultEmailMaxSuggestions = 3;

/// Suggests completed email addresses based on the user's current [input].
///
/// Rules:
/// - Returns empty if `@` is missing or the local part is empty.
/// - Returns empty once the domain fragment already contains `.` to avoid
///   overwriting custom domains.
/// - Matches domain prefixes case-insensitively and preserves [domains] order.
List<String> suggestEmails(
  String input, {
  List<String> domains = defaultEmailDomainSuggestions,
  int maxSuggestions = defaultEmailMaxSuggestions,
}) {
  if (domains.isEmpty || maxSuggestions <= 0) return const <String>[];
  final value = input.trim();
  if (value.isEmpty) return const <String>[];

  final atIndex = value.indexOf('@');
  if (atIndex <= 0) return const <String>[];

  final local = value.substring(0, atIndex);
  final domain = value.substring(atIndex + 1);
  if (local.isEmpty || domain.contains('.')) return const <String>[];

  if (domain.isEmpty) {
    return <String>['$local@${domains.first}'];
  }

  final lowered = domain.toLowerCase();
  final matches = <String>[
    for (final candidate in domains)
      if (candidate.startsWith(lowered)) candidate,
  ];
  return <String>[
    for (final candidate in matches.take(maxSuggestions)) '$local@$candidate',
  ];
}

/// Returns the highest-priority email suggestion for [input], or `null` when
/// no suggestion applies.
String? suggestTopEmail(
  String input, {
  List<String> domains = defaultEmailDomainSuggestions,
}) {
  final suggestions = suggestEmails(input, domains: domains, maxSuggestions: 1);
  return suggestions.isEmpty ? null : suggestions.first;
}
