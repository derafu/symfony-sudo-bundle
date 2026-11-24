<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Event;

use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Contracts\EventDispatcher\Event;

/**
 * Dispatched by `SudoManager::confirmPassword()` before the password is checked.
 *
 * Listeners reject the attempt by throwing an exception (the account is locked, too
 * many attempts), the same way the checks of the passport reject a login.
 */
final class SudoPasswordChecking extends Event
{
    /**
     * @param array<string, string> $factors What else the user sent to prove who they are, by the name of
     *                                       the factor (for example `totp`): the listeners that check a
     *                                       factor read theirs, the core does not read any
     */
    public function __construct(
        public readonly UserInterface&PasswordAuthenticatedUserInterface $user,
        public readonly array $factors = [],
    ) {
    }
}
