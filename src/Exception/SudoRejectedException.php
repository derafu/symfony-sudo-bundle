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
 * Thrown by a listener of `SudoPasswordChecking` to refuse an attempt to confirm
 * sudo mode for a reason of the application, with the message that the user sees
 * (for example, "the account is locked").
 *
 * The bundle does not know those reasons: each application decides when to refuse
 * an attempt and gives the message. The page shows it and the user can try again.
 * For a wrong password or a wrong factor use {@see InvalidSudoCredentialsException},
 * and for too many attempts {@see TooManySudoAttemptsException}.
 */
final class SudoRejectedException extends TranslatableRuntimeException
{
}
