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

use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\PasswordHasherFactory;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasher;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;

/**
 * Where sudo mode cannot be kept: without a request (CLI, message handlers),
 * without a session, in a stateless request or without a user. Nothing is
 * granted there, and nothing counts as granted.
 */
#[CoversClass(SudoManager::class)]
#[UsesClass(SudoSubject::class)]
final class SudoManagerContextTest extends TestCase
{
    private const string SUDO_KEY = '_derafu_sudo.granted';

    public function testWithoutARequestThereIsNoSudoModeAndNothingIsGranted(): void
    {
        $manager = $this->manager(new RequestStack(), $this->tokenStorage('alice'));

        $manager->grant();

        $this->assertSame(0, $manager->remaining());
        $this->assertFalse($manager->isGranted());
    }

    public function testWithoutASessionThereIsNoSudoModeAndNothingIsGranted(): void
    {
        $requestStack = new RequestStack();
        $requestStack->push(new Request());
        $manager = $this->manager($requestStack, $this->tokenStorage('alice'));

        $manager->grant();

        $this->assertSame(0, $manager->remaining());
    }

    public function testAStatelessRequestNeitherGrantsNorSeesSudoMode(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $request = new Request();
        $request->setSession($session);
        $request->attributes->set('_stateless', true);
        $requestStack = new RequestStack();
        $requestStack->push($request);
        $manager = $this->manager($requestStack, $this->tokenStorage('alice'));

        $manager->grant();
        $this->assertFalse($session->has(self::SUDO_KEY), 'A stateless request does not write in the session.');

        // A grant that the session has from a request that was not stateless
        // does not count in a stateless one.
        $session->set(self::SUDO_KEY, ['user' => 'alice', 'at' => time()]);
        $this->assertSame(0, $manager->remaining());

        $request->attributes->set('_stateless', false);
        $this->assertSame(900, $manager->remaining(), 'The same grant counts in a request that is not stateless.');
    }

    public function testWithoutAUserNothingIsGranted(): void
    {
        $session = new Session(new MockArraySessionStorage());
        $request = new Request();
        $request->setSession($session);
        $requestStack = new RequestStack();
        $requestStack->push($request);

        $this->manager($requestStack, new TokenStorage())->grant();

        $this->assertFalse($session->has(self::SUDO_KEY));
    }

    private function manager(RequestStack $requestStack, TokenStorage $tokenStorage): SudoManager
    {
        return new SudoManager(
            $requestStack,
            $tokenStorage,
            new UserPasswordHasher(new PasswordHasherFactory([PasswordAuthenticatedUserInterface::class => ['algorithm' => 'plaintext']])),
            new EventDispatcher(),
            900,
            [],
        );
    }

    private function tokenStorage(string $identifier): TokenStorage
    {
        $user = new InMemoryUser($identifier, null, ['ROLE_USER']);
        $tokenStorage = new TokenStorage();
        $tokenStorage->setToken(new UsernamePasswordToken($user, 'main', $user->getRoles()));

        return $tokenStorage;
    }
}
