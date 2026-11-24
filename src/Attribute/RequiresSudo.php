<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Attribute;

use Attribute;

/**
 * Marks a controller action (or an entire controller class) as
 * requiring "sudo mode" — the user must have confirmed their password
 * recently (within the `ttl` window). Each action that requires sudo
 * starts the window again.
 *
 * When the window has expired, the bundle's `SudoCheckListener` throws
 * a `SudoRequiredException` (an `AccessDeniedException` subclass) and the
 * bundle's `SudoRedirectListener` sends the user to the page that confirms
 * the password, which brings them back with a GET: a GET comes back to itself,
 * and any other method is never repeated for the user (they come back to the
 * page of the action, or to the page that they sent it from, and are told to
 * repeat it). The page where the form is does not have to ask for sudo mode: the
 * guard of `sudo_guard()` keeps the data of the form while the user confirms.
 *
 * Usage:
 *
 *     #[RequiresSudo]
 *     #[Route('/account/delete', methods: ['POST'])]
 *     public function deleteAccount(): Response { ... }
 *
 * Or on the entire controller class:
 *
 *     #[RequiresSudo]
 *     class DangerousSettingsController { ... }
 */
#[Attribute(Attribute::TARGET_METHOD | Attribute::TARGET_CLASS)]
final class RequiresSudo
{
}
