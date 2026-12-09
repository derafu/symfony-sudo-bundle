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

use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Contracts\EventDispatcher\Event;

/**
 * Dispatched when the answer of a method was right and sudo mode was granted.
 *
 * It is the counterpart of {@see SudoPasswordConfirmed} for the methods:
 * listeners clear what they counted.
 */
final class SudoMethodConfirmed extends Event
{
    /**
     * @param non-empty-string $method The name of the method, as in {@see \Derafu\SudoBundle\Contract\SudoMethodInterface::name()}
     */
    public function __construct(
        public readonly UserInterface $user,
        public readonly string $method,
    ) {
    }
}
