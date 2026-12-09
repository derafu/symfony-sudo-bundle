<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Service;

use Derafu\SudoBundle\Contract\SudoManagerInterface;
use Derafu\SudoBundle\Contract\SudoMethodInterface;
use Derafu\SudoBundle\Event\SudoMethodChecking;
use Derafu\SudoBundle\Event\SudoMethodConfirmed;
use Derafu\SudoBundle\Event\SudoMethodFailed;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Event\SudoPasswordConfirmed;
use Derafu\SudoBundle\Event\SudoPasswordFailed;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Session-based sudo manager.
 *
 * Stores in the session, under a private key, the user that proved their
 * identity and the timestamp of the proof. `isGranted()` is true when the user
 * of the session is that one and the timestamp is within the configured TTL
 * window: the proof of a user is not valid for another one that the session
 * has later (impersonation).
 *
 * **CLI / no-session context.** When there is no active request or no
 * session (e.g. CLI commands, message handlers), `isGranted()` returns
 * `false` and `grant()` is a silent no-op. The `SudoCheckListener`
 * only fires on web requests, so CLI code never encounters
 * `SudoRequiredException`.
 */
final class SudoManager implements SudoManagerInterface
{
    private const SESSION_KEY = '_derafu_sudo.granted';

    /**
     * @param iterable<SudoMethodInterface> $methods
     */
    public function __construct(
        private readonly RequestStack $requestStack,
        private readonly TokenStorageInterface $tokenStorage,
        private readonly UserPasswordHasherInterface $passwordHasher,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly int $sudoTtl,
        #[AutowireIterator('derafu_sudo.method')]
        private readonly iterable $methods,
    ) {
    }

    public function isGranted(): bool
    {
        return $this->remaining() > 0;
    }

    public function remaining(): int
    {
        $request = $this->requestStack->getCurrentRequest();

        if ($request === null || !$request->hasSession()) {
            return 0;
        }

        if ($request->attributes->get('_stateless', false)) {
            return 0;
        }

        $grant = $request->getSession()->get(self::SESSION_KEY);

        if (!is_array($grant) || !is_int($grant['at'] ?? null)) {
            return 0;
        }

        // The proof of identity belongs to one user: when the session has
        // another one now (impersonation), it does not count.
        if (($grant['user'] ?? null) !== $this->currentUser()) {
            return 0;
        }

        return max(0, $this->sudoTtl - (time() - $grant['at']));
    }

    public function grant(): void
    {
        $request = $this->requestStack->getCurrentRequest();

        if ($request === null || !$request->hasSession()) {
            return;
        }

        if ($request->attributes->get('_stateless', false)) {
            return;
        }

        $user = $this->currentUser();

        // Without a user there is no one to give the proof to.
        if ($user === null) {
            return;
        }

        $request->getSession()->set(self::SESSION_KEY, ['user' => $user, 'at' => time()]);
    }

    public function confirmPassword(
        UserInterface&PasswordAuthenticatedUserInterface $user,
        string $plainPassword,
        array $factors = []
    ): void {
        // The listeners reject the attempt (account locked, too many attempts)
        // by throwing, before the password is checked.
        $this->eventDispatcher->dispatch(new SudoPasswordChecking($user, $factors));

        if (!$this->passwordHasher->isPasswordValid($user, $plainPassword)) {
            $this->eventDispatcher->dispatch(new SudoPasswordFailed($user));

            throw new InvalidSudoCredentialsException();
        }

        $this->grant();

        $this->eventDispatcher->dispatch(new SudoPasswordConfirmed($user));
    }

    public function confirmWith(UserInterface $user, string $method, string $response): void
    {
        // The listeners reject the attempt (account locked, too many attempts)
        // by throwing, before the answer is verified.
        $this->eventDispatcher->dispatch(new SudoMethodChecking($user, $method));

        $found = $this->method($method);

        if ($found === null || !$found->verify($user, $response)) {
            $this->eventDispatcher->dispatch(new SudoMethodFailed($user, $method));

            throw new InvalidSudoCredentialsException();
        }

        $this->grant();

        $this->eventDispatcher->dispatch(new SudoMethodConfirmed($user, $method));
    }

    /**
     * The method with that name, or null when there is none.
     */
    private function method(string $name): ?SudoMethodInterface
    {
        foreach ($this->methods as $method) {
            if ($method->name() === $name) {
                return $method;
            }
        }

        return null;
    }

    /**
     * Who the current user is for sudo mode: see {@see SudoSubject}.
     */
    private function currentUser(): ?string
    {
        $user = $this->tokenStorage->getToken()?->getUser();

        return $user === null ? null : SudoSubject::of($user);
    }
}
