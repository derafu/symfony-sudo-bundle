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
 * Dispatched when the password was right and sudo mode was granted.
 *
 * Listeners clear what they counted, the same way they do after a successful login.
 */
final class SudoPasswordConfirmed extends Event
{
    public function __construct(
        public readonly UserInterface&PasswordAuthenticatedUserInterface $user
    ) {
    }
}
