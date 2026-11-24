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

use Derafu\SudoBundle\Attribute\RequiresSudo;

/**
 * A controller that asks for sudo mode in all its actions, and one that does not.
 */
#[RequiresSudo]
final class SensitiveController
{
    public function change(): void
    {
    }

    public function __invoke(): void
    {
    }
}
