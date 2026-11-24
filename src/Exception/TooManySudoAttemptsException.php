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

use DateTimeImmutable;
use Derafu\Translation\Exception\Core\TranslatableRuntimeException;

/**
 * Thrown when an action that can be tried over and over (confirming the
 * password for sudo mode, for example) was tried too many times.
 */
final class TooManySudoAttemptsException extends TranslatableRuntimeException
{
    /**
     * When the action can be tried again.
     */
    public private(set) DateTimeImmutable $retryAfter;

    public static function retryAt(DateTimeImmutable $retryAfter): self
    {
        $minutes = max(1, (int) ceil(($retryAfter->getTimestamp() - time()) / 60));

        $exception = new self(['Too many attempts. Try again in {minutes} minutes.', 'minutes' => $minutes]);
        $exception->retryAfter = $retryAfter;

        return $exception;
    }
}
