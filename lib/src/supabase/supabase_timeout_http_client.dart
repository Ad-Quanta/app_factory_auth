import 'dart:async';

import 'package:http/http.dart' as http;

/// Applies a uniform connect and response-stream timeout to every HTTP request
/// issued through Supabase.
///
/// Prevents requests where headers arrive promptly but the body stream stalls
/// from hanging the application indefinitely.
class SupabaseTimeoutHttpClient extends http.BaseClient {
  /// Creates a [SupabaseTimeoutHttpClient] wrapping [_delegate].
  SupabaseTimeoutHttpClient(
    this._delegate, {
    this.timeout = const Duration(seconds: 15),
  });

  final http.Client _delegate;

  /// Timeout applied to both initial headers (`send`) and response byte stream.
  final Duration timeout;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final response = await _delegate.send(request).timeout(timeout);
    return http.StreamedResponse(
      response.stream.timeout(timeout),
      response.statusCode,
      contentLength: response.contentLength,
      request: response.request,
      headers: response.headers,
      isRedirect: response.isRedirect,
      persistentConnection: response.persistentConnection,
      reasonPhrase: response.reasonPhrase,
    );
  }

  @override
  void close() => _delegate.close();
}
