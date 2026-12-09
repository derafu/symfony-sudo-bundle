<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Exception;

use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * Thrown when a controller requires sudo mode but the window has expired.
 *
 * Extends `AccessDeniedException` so Symfony's security exception
 * handling (firewall entry points, access-denied handlers) picks it up
 * automatically. The bundle's `SudoRedirectListener` answers it with a
 * redirect to the page of sudo mode, where the user confirms their identity.
 *
 * It says that an action needs sudo mode. It does not say that a password was
 * wrong: for that see `InvalidSudoCredentialsException`.
 */
final class SudoRequiredException extends AccessDeniedException
{
    public function __construct()
    {
        parent::__construct('Sudo mode required. Confirm your identity.');
    }
}
