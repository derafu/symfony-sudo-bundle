<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Fixture;

use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/**
 * The users of the tests, by identifier: the tests add them and the firewall
 * finds them (and refreshes them from the session).
 *
 * @implements UserProviderInterface<User|PasswordlessUser|EquatableUser>
 */
final class UserProvider implements UserProviderInterface
{
    /**
     * @var array<string, User|PasswordlessUser|EquatableUser>
     */
    private array $users = [];

    /**
     * @var array<string, string>
     */
    private array $renamed = [];

    public function add(User|PasswordlessUser|EquatableUser $user): void
    {
        $this->users[$user->getUserIdentifier()] = $user;
    }

    public function loadUserByIdentifier(string $identifier): UserInterface
    {
        return $this->users[$identifier] ?? throw new UserNotFoundException();
    }

    /**
     * The user that had the identifier `$from` has now the identifier `$to`, as
     * when the user edits their email: the session of the old one is refreshed
     * with the new one.
     */
    public function rename(string $from, string $to): void
    {
        $this->renamed[$from] = $to;
    }

    public function refreshUser(UserInterface $user): UserInterface
    {
        $identifier = $user->getUserIdentifier();

        return $this->loadUserByIdentifier($this->renamed[$identifier] ?? $identifier);
    }

    public function supportsClass(string $class): bool
    {
        return in_array($class, [User::class, PasswordlessUser::class, EquatableUser::class, StableIdUser::class], true);
    }
}
