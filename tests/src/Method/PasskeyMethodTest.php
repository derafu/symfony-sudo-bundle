<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Method;

use Derafu\SudoBundle\Controller\SudoController;
use Derafu\SudoBundle\DerafuSudoBundle;
use Derafu\SudoBundle\EventListener\SudoCheckListener;
use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\SudoBundle\EventListener\SudoOnLoginListener;
use Derafu\SudoBundle\EventListener\SudoRedirectListener;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use Derafu\SudoBundle\Method\PasskeyMethod;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\TestsSudoBundle\Fixture\PasskeyUserRepository;
use Derafu\TestsSudoBundle\Fixture\UserProvider;
use Derafu\TestsSudoBundle\FunctionalTestCase;
use LogicException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The method of the passkeys used from code (not from its routes), with the
 * services of the application: what it does outside of a request, or when the
 * passkeys of the user are gone between the challenge and the answer.
 */
#[CoversClass(PasskeyMethod::class)]
#[UsesClass(DerafuSudoBundle::class)]
#[UsesClass(SudoController::class)]
#[UsesClass(SudoManager::class)]
#[UsesClass(SudoSubject::class)]
#[UsesClass(SudoTarget::class)]
#[UsesClass(SudoCheckListener::class)]
#[UsesClass(SudoGuardListener::class)]
#[UsesClass(SudoOnLoginListener::class)]
#[UsesClass(SudoRedirectListener::class)]
#[UsesClass(SudoRequiredException::class)]
final class PasskeyMethodTest extends FunctionalTestCase
{
    public function testThereIsNoChallengeForAUserWithoutPasskeys(): void
    {
        $user = $this->createUser('pm-nochallenge');

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The user has no passkey: the method is not available for them.');

        $this->inRequest($this->newSession(), fn () => $this->method()->challenge($this->user($user)));
    }

    public function testThereIsNoChallengeOutsideOfARequest(): void
    {
        $user = $this->createUser('pm-nochallengerequest');
        $this->addPasskey($user);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('The challenge of a passkey is given in a request with a session.');

        $this->method()->challenge($this->user($user));
    }

    public function testThereIsNoChallengeInARequestWithoutASession(): void
    {
        $user = $this->createUser('pm-nochallengesession');
        $this->addPasskey($user);
        $requestStack = self::service(RequestStack::class);
        $this->assertInstanceOf(RequestStack::class, $requestStack);
        $requestStack->push(Request::create('/'));

        try {
            $this->expectException(LogicException::class);
            $this->expectExceptionMessage('The challenge of a passkey is given in a request with a session.');

            $this->method()->challenge($this->user($user));
        } finally {
            $requestStack->pop();
        }
    }

    public function testNothingIsVerifiedOutsideOfARequest(): void
    {
        $user = $this->createUser('pm-norequest');
        $passkey = $this->addPasskey($user);
        $session = $this->newSession();
        $options = $this->challengeOf($user, $session);

        $this->assertFalse($this->method()->verify($this->user($user), $passkey->answer($options)));
    }

    public function testTheAnswerOfAUserWhosePasskeysAreGoneIsRejected(): void
    {
        $user = $this->createUser('pm-gone');
        $passkey = $this->addPasskey($user);
        $session = $this->newSession();

        // With the passkeys, the answer is right.
        $this->assertTrue($this->verifyIn($session, $user, $passkey->answer($this->challengeOf($user, $session), counter: 1)));

        $options = $this->challengeOf($user, $session);
        $users = self::service(PasskeyUserRepository::class);
        $this->assertInstanceOf(PasskeyUserRepository::class, $users);
        $users->remove($user);

        $this->assertFalse($this->verifyIn($session, $user, $passkey->answer($options, counter: 2)));
    }

    public function testTheAnswerToTheChallengeOfAnotherUserOfTheSessionIsRejected(): void
    {
        // The session asked for the challenge of one user (as when an admin
        // switches to another user), and the answer is checked for another.
        $admin = $this->createUser('pm-admin');
        $passkey = $this->addPasskey($admin);
        $other = $this->createUser('pm-switched');
        $this->addPasskey($other);
        $session = $this->newSession();
        $options = $this->challengeOf($admin, $session);

        $this->assertFalse($this->verifyIn($session, $other, $passkey->answer($options, counter: 1)));
    }

    private function method(): PasskeyMethod
    {
        $method = self::service(PasskeyMethod::class);
        $this->assertInstanceOf(PasskeyMethod::class, $method);

        return $method;
    }

    private function user(string $identifier): UserInterface
    {
        $users = self::service(UserProvider::class);
        $this->assertInstanceOf(UserProvider::class, $users);

        return $users->loadUserByIdentifier($identifier);
    }

    /**
     * The challenge that the route gives to the user in the session.
     *
     * @return array<string, mixed>
     */
    private function challengeOf(string $user, Session $session): array
    {
        $response = $this->call('GET', '/auth/sudo/method/passkey/challenge', $user, $session);
        $this->assertStatus(200, $response);
        $options = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($options);

        /** @var array<string, mixed> $options */
        return $options;
    }

    /**
     * Verifies the answer as within a request of the session.
     */
    private function verifyIn(Session $session, string $user, string $answer): bool
    {
        return $this->inRequest($session, fn (): bool => $this->method()->verify($this->user($user), $answer));
    }

    /**
     * Runs the code as within a request of the session.
     *
     * @template T
     * @param callable(): T $code
     * @return T
     */
    private function inRequest(Session $session, callable $code): mixed
    {
        $request = Request::create('/');
        $request->setSession($session);
        $requestStack = self::service(RequestStack::class);
        $this->assertInstanceOf(RequestStack::class, $requestStack);
        $requestStack->push($request);

        try {
            return $code();
        } finally {
            $requestStack->pop();
        }
    }
}
