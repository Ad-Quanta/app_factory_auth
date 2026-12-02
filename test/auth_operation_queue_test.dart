import 'dart:async';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('AuthOperationQueue', () {
    test(
      'serializes concurrent operations and does not poison on failure',
      () async {
        final logger = FakeAppLogger();
        final busyEvents = <bool>[];
        final queue = AuthOperationQueue(
          logger: logger,
          onBusyChanged: busyEvents.add,
        );

        final order = <String>[];
        final gate = Completer<void>();

        final first = queue.enqueue<void>('op1', (epoch) async {
          order.add('op1:start:$epoch');
          await gate.future;
          order.add('op1:fail');
          throw StateError('boom');
        });

        final second = queue.enqueue<String>('op2', (epoch) async {
          order.add('op2:start:$epoch');
          return 'ok';
        });

        expect(queue.isBusy, isTrue);
        expect(queue.pendingCount, 2);

        gate.complete();
        await expectLater(first, throwsA(isA<StateError>()));
        expect(await second, 'ok');

        expect(queue.isBusy, isFalse);
        expect(queue.pendingCount, 0);
        expect(order, <String>['op1:start:0', 'op1:fail', 'op2:start:0']);
        expect(busyEvents, <bool>[true, false]);
        expect(
          logger.events.map((e) => e.eventName),
          contains('auth.queue.failed'),
        );
        expect(
          logger.events.map((e) => e.eventName),
          contains('auth.queue.completed'),
        );
      },
    );

    test(
      'advanceSignOutEpoch bypasses queue and invalidates stale work',
      () async {
        final queue = AuthOperationQueue();
        final firstStarted = Completer<void>();
        final firstRelease = Completer<void>();
        bool? midFlightCurrent;

        final first = queue.enqueueIfCurrent<String>('restore', (
          isStillCurrent,
        ) async {
          firstStarted.complete();
          await firstRelease.future;
          midFlightCurrent = isStillCurrent();
          return midFlightCurrent! ? 'committed' : null;
        });

        final staleQueued = queue.enqueueIfCurrent<String>(
          'queued_refresh',
          (_) async => 'should-not-run',
        );

        await firstStarted.future;

        // Sign-out advances epoch immediately without waiting on _tail.
        final newEpoch = queue.advanceSignOutEpoch();
        expect(newEpoch, 1);
        expect(queue.isEpochCurrent(0), isFalse);
        expect(queue.isEpochCurrent(1), isTrue);

        firstRelease.complete();

        expect(await first, isNull);
        expect(midFlightCurrent, isFalse);
        expect(await staleQueued, isNull);

        // A new operation queued after sign-out captures the new epoch.
        final postSignOut = await queue.enqueueIfCurrent<String>(
          'fresh_login',
          (isStillCurrent) async => isStillCurrent() ? 'signed_in' : null,
        );
        expect(postSignOut, 'signed_in');
      },
    );
  });
}
