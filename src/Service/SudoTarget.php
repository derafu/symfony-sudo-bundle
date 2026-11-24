<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Service;

/**
 * The paths of the application that the user can be sent to after confirming the
 * password.
 *
 * Only a path of this same application is accepted: it must start with a single
 * `/`. Anything else (`//host`, `/\host`, `https://host`, control characters) is
 * a way to send the user to another site.
 */
final class SudoTarget
{
    /**
     * The path, or null if it is not a path of this application.
     */
    public static function local(?string $target): ?string
    {
        if ($target === null
            || !str_starts_with($target, '/')
            || str_starts_with($target, '//')
            || str_contains($target, '\\')
            || preg_match('/[\x00-\x1F\x7F]/', $target) === 1
        ) {
            return null;
        }

        return $target;
    }
}
