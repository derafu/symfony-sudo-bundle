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

use Derafu\Translation\Exception\Core\TranslatableRuntimeException;

/**
 * Thrown when the user tries to confirm sudo mode and what they gave is not
 * right: the password, or a second factor such as the two-factor code.
 *
 * It is not {@see SudoRequiredException}: that one says that an action needs
 * sudo mode and sends the user to confirm it, this one says that the
 * confirmation failed. The code that confirms catches it to show the form again.
 */
final class InvalidSudoCredentialsException extends TranslatableRuntimeException
{
    public function __construct()
    {
        parent::__construct('The password or the verification code is not correct.');
    }
}
