/// UI-free authentication foundation for App Factory Flutter applications.
///
/// The host application is responsible for calling `Supabase.initialize(...)`
/// (optionally passing [SupabaseTimeoutHttpClient]) and injecting the resulting
/// `SupabaseClient` into [SupabaseAuthGateway], [SupabaseGuestBootstrap], and
/// [SupabaseAccountDeletionClient].
library;

export 'src/config/app_auth_config.dart';
export 'src/contracts/account_deletion_gateway.dart';
export 'src/contracts/auth_gateway.dart';
export 'src/contracts/social_auth_client.dart';
export 'src/fakes/fake_account_deletion_gateway.dart';
export 'src/fakes/fake_auth_gateway.dart';
export 'src/fakes/fake_social_auth_client.dart';
export 'src/models/auth_failure.dart';
export 'src/models/auth_identity.dart';
export 'src/models/auth_outcome.dart';
export 'src/models/auth_session_event.dart';
export 'src/models/delete_account_result.dart';
export 'src/models/pending_email_verification.dart';
export 'src/queue/auth_operation_queue.dart';
export 'src/supabase/native_apple_sign_in_client.dart';
export 'src/supabase/native_google_sign_in_client.dart';
export 'src/supabase/supabase_account_deletion_client.dart';
export 'src/supabase/supabase_auth_gateway.dart';
export 'src/supabase/supabase_guest_bootstrap.dart';
export 'src/supabase/supabase_timeout_http_client.dart';
export 'src/utils/auth_error_mapper.dart';
export 'src/utils/email_link_failure.dart';
export 'src/utils/email_suggestions.dart';
export 'src/utils/password_policy.dart';
