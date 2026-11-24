<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\EventListener;

use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Event\SudoPasswordConfirmed;
use Derafu\SudoBundle\EventListener\SudoThrottleListener;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\TestsSudoBundle\Fixture\StableIdUser;
use Derafu\TestsSudoBundle\Fixture\User;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

#[CoversClass(SudoThrottleListener::class)]
#[UsesClass(SudoPasswordChecking::class)]
#[UsesClass(SudoPasswordConfirmed::class)]
#[UsesClass(SudoSubject::class)]
#[UsesClass(TooManySudoAttemptsException::class)]
#[AllowMockObjectsWithoutExpectations]
final class SudoThrottleListenerTest extends TestCase
{
    public function testAcceptsAttemptsUntilTheLimit(): void
    {
        $listener = $this->createListener(limit: 2);
        $event = new SudoPasswordChecking($this->createUser('a@example.com'));

        $listener->onChecking($event);
        $listener->onChecking($event);

        $this->expectNotToPerformAssertions();
    }

    public function testRejectsTheAttemptBeyondTheLimit(): void
    {
        $listener = $this->createListener(limit: 2);
        $event = new SudoPasswordChecking($this->createUser('a@example.com'));

        $listener->onChecking($event);
        $listener->onChecking($event);

        $this->expectException(TooManySudoAttemptsException::class);

        $listener->onChecking($event);
    }

    public function testTheRejectionSaysWhenToTryAgain(): void
    {
        $listener = $this->createListener(limit: 1);
        $event = new SudoPasswordChecking($this->createUser('a@example.com'));
        $listener->onChecking($event);

        try {
            $listener->onChecking($event);
            $this->fail('The second attempt must be rejected.');
        } catch (TooManySudoAttemptsException $e) {
            $this->assertGreaterThan(time(), $e->retryAfter->getTimestamp());
        }
    }

    public function testEachUserHasItsOwnCount(): void
    {
        $listener = $this->createListener(limit: 1);

        $listener->onChecking(new SudoPasswordChecking($this->createUser('a@example.com')));
        $listener->onChecking(new SudoPasswordChecking($this->createUser('b@example.com')));

        $this->expectNotToPerformAssertions();
    }

    public function testAConfirmedPasswordClearsTheCount(): void
    {
        $listener = $this->createListener(limit: 1);
        $user = $this->createUser('a@example.com');

        $listener->onChecking(new SudoPasswordChecking($user));
        $listener->onConfirmed(new SudoPasswordConfirmed($user));
        $listener->onChecking(new SudoPasswordChecking($user));

        $this->expectNotToPerformAssertions();
    }

    public function testTheCountFollowsTheStableIdWhenTheIdentifierChanges(): void
    {
        $listener = $this->createListener(limit: 2);
        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('old@example.com', 'id-1')));
        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('old@example.com', 'id-1')));

        // The user edits their email: the count is still theirs.
        $this->expectException(TooManySudoAttemptsException::class);

        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('new@example.com', 'id-1')));
    }

    public function testTwoUsersWithTheSameIdentifierButOtherIdsHaveTheirOwnCount(): void
    {
        $listener = $this->createListener(limit: 1);

        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('same@example.com', 'id-1')));
        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('same@example.com', 'id-2')));

        $this->expectNotToPerformAssertions();
    }

    public function testAConfirmedPasswordClearsTheCountOfTheStableId(): void
    {
        $listener = $this->createListener(limit: 1);
        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('old@example.com', 'id-1')));

        $listener->onConfirmed(new SudoPasswordConfirmed(new StableIdUser('new@example.com', 'id-1')));
        $listener->onChecking(new SudoPasswordChecking(new StableIdUser('old@example.com', 'id-1')));

        $this->expectNotToPerformAssertions();
    }

    private function createListener(int $limit): SudoThrottleListener
    {
        return new SudoThrottleListener(new RateLimiterFactory([
            'id' => 'sudo',
            'policy' => 'sliding_window',
            'limit' => $limit,
            'interval' => '15 minutes',
        ], new InMemoryStorage()));
    }

    /**
     * @param non-empty-string $identifier
     */
    private function createUser(string $identifier): User
    {
        return new User($identifier);
    }
}
