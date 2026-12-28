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

use Derafu\SudoBundle\Event\SudoFactorFailed;
use Derafu\SudoBundle\Event\SudoPasswordFailed;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * A listener of the application that keeps the failed attempts to confirm sudo
 * mode with the password and with each factor.
 */
final class FailedAttemptsRecorder
{
    /**
     * @var list<string> The user of each failed password.
     */
    public array $passwordFailed = [];

    /**
     * @var list<string> The user and the factor of each failed factor (`user:factor`).
     */
    public array $factorFailed = [];

    #[AsEventListener]
    public function onPasswordFailed(SudoPasswordFailed $event): void
    {
        $this->passwordFailed[] = $event->user->getUserIdentifier();
    }

    #[AsEventListener]
    public function onFactorFailed(SudoFactorFailed $event): void
    {
        $this->factorFailed[] = $event->user->getUserIdentifier() . ':' . $event->factor;
    }
}
