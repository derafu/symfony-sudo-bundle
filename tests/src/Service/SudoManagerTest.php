<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Service;

use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Event\SudoPasswordConfirmed;
use Derafu\SudoBundle\Event\SudoPasswordFailed;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\TestsSudoBundle\Fixture\StableIdUser;
use Derafu\TestsSudoBundle\Fixture\User;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\PasswordHasherFactory;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasher;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;

#[CoversClass(SudoManager::class)]
#[UsesClass(InvalidSudoCredentialsException::class)]
#[UsesClass(SudoSubject::class)]
#[UsesClass(SudoPasswordChecking::class)]
#[UsesClass(SudoPasswordConfirmed::class)]
#[UsesClass(SudoPasswordFailed::class)]
#[UsesClass(TooManySudoAttemptsException::class)]
final class SudoManagerTest extends TestCase
{
    public function testIsGrantedReturnsFalseWhenNeverGranted(): void
    {
        $manager = $this->createManager($this->requestStackWithSession());

        $this->assertFalse($manager->isGranted());
    }

    public function testRemainingCountsDownFromTheTtlAndDoesNotStartTheWindowAgain(): void
    {
        $requestStack = $this->requestStackWithSession();
        $manager = $this->createManager($requestStack, sudoTtl: 600);
        $manager->grant();
        $this->assertSame(600, $manager->remaining());

        $request = $requestStack->getCurrentRequest();
        $this->assertNotNull($request);
        $session = $request->getSession();
        $grant = $session->get('_derafu_sudo.granted');
        $this->assertIsArray($grant);
        $this->assertIsInt($grant['at'] ?? null);
        $grant['at'] -= 100;
        $session->set('_derafu_sudo.granted', $grant);

        $this->assertSame(500, $manager->remaining());
        $this->assertSame(500, $manager->remaining(), 'Asking does not renew it.');

        $grant['at'] -= 1000;
        $session->set('_derafu_sudo.granted', $grant);
        $this->assertSame(0, $manager->remaining(), 'It is never negative.');
    }

    public function testRemainingIsZeroForAnotherUserOfTheSession(): void
    {
        $tokenStorage = $this->tokenStorageFor('alice');
        $manager = $this->createManager($this->requestStackWithSession(), tokenStorage: $tokenStorage);
        $manager->grant();

        $tokenStorage->setToken($this->tokenFor('bob'));

        $this->assertSame(0, $manager->remaining());
    }

    public function testGrantThenIsGrantedReturnsTrue(): void
    {
        $requestStack = $this->requestStackWithSession();
        $manager = $this->createManager($requestStack);

        $manager->grant();

        $this->assertTrue($manager->isGranted());
    }

    public function testIsGrantedReturnsFalseAfterTtlExpires(): void
    {
        $requestStack = $this->requestStackWithSession();
        // TTL of 1 second.
        $manager = $this->createManager($requestStack, sudoTtl: 1);

        $manager->grant();

        // Manipulate session to simulate time passing.
        $request = $requestStack->getCurrentRequest();
        $this->assertNotNull($request);
        $session = $request->getSession();
        $grant = $session->get('_derafu_sudo.granted');
        $this->assertIsArray($grant);
        $grant['at'] = time() - 2;
        $session->set('_derafu_sudo.granted', $grant);

        $this->assertFalse($manager->isGranted());
    }

    public function testIsGrantedReturnsFalseWhenTheSessionHasAnotherUser(): void
    {
        $requestStack = $this->requestStackWithSession();
        $tokenStorage = $this->tokenStorageFor('alice');
        $manager = $this->createManager($requestStack, tokenStorage: $tokenStorage);

        $manager->grant();
        $this->assertTrue($manager->isGranted());

        // The same session, now with another user (an impersonation).
        $tokenStorage->setToken($this->tokenFor('bob'));
        $this->assertFalse($manager->isGranted());

        // And back to the first one.
        $tokenStorage->setToken($this->tokenFor('alice'));
        $this->assertTrue($manager->isGranted());
    }

    public function testTheStableIdOfTheUserTellsWhoHasSudoWhenTheIdentifierChanges(): void
    {
        $requestStack = $this->requestStackWithSession();
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new UsernamePasswordToken(new StableIdUser('old@example.com', 'id-1'), 'main', ['ROLE_USER']));
        $manager = $this->createManager($requestStack, tokenStorage: $tokenStorage);
        $manager->grant();

        // The same user with another identifier (an email that was edited).
        $tokenStorage->setToken(new UsernamePasswordToken(new StableIdUser('new@example.com', 'id-1'), 'main', ['ROLE_USER']));
        $this->assertTrue($manager->isGranted());

        // Another user, even with the identifier that the first one had.
        $tokenStorage->setToken(new UsernamePasswordToken(new StableIdUser('old@example.com', 'id-2'), 'main', ['ROLE_USER']));
        $this->assertFalse($manager->isGranted());
    }

    public function testIsGrantedReturnsFalseWhenTheSessionHasAValueThatIsNotAGrant(): void
    {
        $requestStack = $this->requestStackWithSession();
        $manager = $this->createManager($requestStack);

        $request = $requestStack->getCurrentRequest();
        $this->assertNotNull($request);
        $request->getSession()->set('_derafu_sudo.granted', time());

        $this->assertFalse($manager->isGranted());

        // A grant of the user whose time is not a number.
        $request->getSession()->set('_derafu_sudo.granted', ['user' => 'alice', 'at' => (string) time()]);

        $this->assertSame(0, $manager->remaining());
    }

    public function testConfirmPasswordGrantsOnValidPassword(): void
    {
        $user = $this->alice();


        $requestStack = $this->requestStackWithSession();
        $manager = $this->createManager($requestStack);

        $manager->confirmPassword($user, 'correct');

        $this->assertTrue($manager->isGranted());
    }

    public function testConfirmPasswordThrowsOnInvalidPassword(): void
    {
        $user = $this->alice();


        $manager = $this->createManager($this->requestStackWithSession());

        $this->expectException(InvalidSudoCredentialsException::class);

        $manager->confirmPassword($user, 'wrong');
    }

    public function testConfirmPasswordDispatchesTheEventsOfASuccessfulConfirmation(): void
    {
        $user = $this->alice();

        $events = [];
        $dispatcher = new EventDispatcher();
        foreach ([SudoPasswordChecking::class, SudoPasswordFailed::class, SudoPasswordConfirmed::class] as $class) {
            $dispatcher->addListener($class, function (SudoPasswordChecking|SudoPasswordFailed|SudoPasswordConfirmed $event) use (&$events, $user): void {
                $this->assertSame($user, $event->user);
                $events[] = $event::class;
            });
        }

        $manager = $this->createManager($this->requestStackWithSession(), dispatcher: $dispatcher);
        $manager->confirmPassword($user, 'correct');

        $this->assertSame([SudoPasswordChecking::class, SudoPasswordConfirmed::class], $events);
    }

    public function testConfirmPasswordDispatchesTheEventsOfAFailedConfirmation(): void
    {
        $user = $this->alice();

        $events = [];
        $dispatcher = new EventDispatcher();
        foreach ([SudoPasswordChecking::class, SudoPasswordFailed::class, SudoPasswordConfirmed::class] as $class) {
            $dispatcher->addListener($class, function (SudoPasswordChecking|SudoPasswordFailed|SudoPasswordConfirmed $event) use (&$events): void {
                $events[] = $event::class;
            });
        }

        $requestStack = $this->requestStackWithSession();
        $manager = $this->createManager($requestStack, dispatcher: $dispatcher);

        try {
            $manager->confirmPassword($user, 'wrong');
            $this->fail('A wrong password must be rejected.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertSame([SudoPasswordChecking::class, SudoPasswordFailed::class], $events);
            $this->assertFalse($manager->isGranted());
        }
    }

    public function testConfirmPasswordGivesTheFactorsToTheListeners(): void
    {
        $user = $this->alice();

        $received = null;
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(SudoPasswordChecking::class, function (SudoPasswordChecking $event) use (&$received): void {
            $received = $event->factors;
        });

        $manager = $this->createManager($this->requestStackWithSession(), dispatcher: $dispatcher);
        $manager->confirmPassword($user, 'correct', ['totp' => '123456']);

        $this->assertSame(['totp' => '123456'], $received);
    }

    public function testConfirmPasswordWithoutFactorsGivesNone(): void
    {
        $user = $this->alice();

        $received = null;
        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(SudoPasswordChecking::class, function (SudoPasswordChecking $event) use (&$received): void {
            $received = $event->factors;
        });

        $manager = $this->createManager($this->requestStackWithSession(), dispatcher: $dispatcher);
        $manager->confirmPassword($user, 'correct');

        $this->assertSame([], $received);
    }

    public function testAListenerRejectsTheAttemptBeforeThePasswordIsChecked(): void
    {
        $user = $this->alice();

        $dispatcher = new EventDispatcher();
        $dispatcher->addListener(SudoPasswordChecking::class, function (): void {
            throw TooManySudoAttemptsException::retryAt(new \DateTimeImmutable('+15 minutes'));
        });

        $requestStack = $this->requestStackWithSession();
        $manager = $this->createManager($requestStack, dispatcher: $dispatcher);

        $failed = false;
        $dispatcher->addListener(SudoPasswordFailed::class, function () use (&$failed): void {
            $failed = true;
        });

        // A wrong password: had it been checked, the attempt would fail as a
        // wrong password, and not as the listener says.
        try {
            $manager->confirmPassword($user, 'wrong');
            $this->fail('The attempt must be rejected.');
        } catch (TooManySudoAttemptsException) {
            $this->assertFalse($failed, 'The password was not checked.');
            $this->assertFalse($manager->isGranted());
        }
    }

    private function createManager(
        RequestStack $requestStack,
        int $sudoTtl = 900,
        ?EventDispatcherInterface $dispatcher = null,
        ?TokenStorageInterface $tokenStorage = null
    ): SudoManager {
        return new SudoManager(
            $requestStack,
            $tokenStorage ?? $this->tokenStorageFor('alice'),
            $this->hasher(),
            $dispatcher ?? new EventDispatcher(),
            $sudoTtl,
            [],
        );
    }

    /**
     * The hasher of the passwords, with the cheapest cost so the tests are fast.
     */
    private function hasher(): UserPasswordHasher
    {
        return new UserPasswordHasher(new PasswordHasherFactory([
            PasswordAuthenticatedUserInterface::class => ['algorithm' => 'bcrypt', 'cost' => 4],
        ]));
    }

    /**
     * The user `alice`, whose password is `correct`.
     */
    private function alice(): User
    {
        return new User('alice', $this->hasher()->hashPassword(new User('alice'), 'correct'));
    }

    private function tokenStorageFor(string $identifier): TokenStorage
    {
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken($this->tokenFor($identifier));

        return $tokenStorage;
    }

    private function tokenFor(string $identifier): UsernamePasswordToken
    {
        $user = new InMemoryUser($identifier, null, ['ROLE_USER']);

        return new UsernamePasswordToken($user, 'main', $user->getRoles());
    }

    private function requestStackWithSession(): RequestStack
    {
        $session = new Session(new MockArraySessionStorage());
        $request = new Request();
        $request->setSession($session);

        $requestStack = new RequestStack();
        $requestStack->push($request);

        return $requestStack;
    }
}
