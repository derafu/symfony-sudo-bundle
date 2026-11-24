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
 * Dispatched when the password given to confirm sudo mode is not the one of the user.
 *
 * It is dispatched when every second factor that the user has to give was right:
 * a wrong factor rejects the attempt before the password is checked, and
 * dispatches {@see SudoFactorFailed}. Each failed attempt dispatches one of the
 * two. Listeners count the failure, the same way they count a failed login.
 */
final class SudoPasswordFailed extends Event
{
    public function __construct(
        public readonly UserInterface&PasswordAuthenticatedUserInterface $user
    ) {
    }
}
