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
 * Dispatched by `SudoManager::confirmWith()` before the answer of a method
 * ({@see \Derafu\SudoBundle\Contract\SudoMethodInterface}) is verified.
 *
 * It is the counterpart of {@see SudoPasswordChecking} for the methods: listeners
 * reject the attempt by throwing an exception (the account is locked, too many
 * attempts).
 */
final class SudoMethodChecking extends Event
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
