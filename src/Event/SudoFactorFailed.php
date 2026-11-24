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
 * Dispatched when a second factor that the user has to give to confirm sudo mode
 * is wrong, or was not given ({@see \Derafu\SudoBundle\Contract\SudoFactorInterface}).
 *
 * The password was not checked: the attempt is rejected before. It is the
 * counterpart of {@see SudoPasswordFailed}, and each failed attempt dispatches
 * one of the two:
 *
 *   - `SudoPasswordFailed`: every factor was right and the password was not.
 *   - `SudoFactorFailed`: a factor was wrong, whatever the password.
 *
 * An attempt that is rejected before (the limit of attempts, or a listener of
 * {@see SudoPasswordChecking}) dispatches neither. Listeners count the failure,
 * the same way they count a failed login.
 */
final class SudoFactorFailed extends Event
{
    /**
     * @param non-empty-string $factor The name of the factor, as in {@see \Derafu\SudoBundle\Contract\SudoFactorInterface::name()}
     */
    public function __construct(
        public readonly UserInterface&PasswordAuthenticatedUserInterface $user,
        public readonly string $factor,
    ) {
    }
}
