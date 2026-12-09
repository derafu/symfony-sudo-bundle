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

use Derafu\SudoBundle\Event\SudoMethodChecking;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Exception\SudoRejectedException;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * What an application does to refuse the attempts of some users (for example the
 * ones of an account that is locked): it listens to the events of the password
 * and of the methods, and throws the exception of the bundle with the message
 * that the user sees.
 */
final class BlockedUserListener
{
    #[AsEventListener]
    public function __invoke(SudoPasswordChecking $event): void
    {
        if (str_starts_with($event->user->getUserIdentifier(), 'blocked')) {
            throw new SudoRejectedException('This account is blocked.');
        }
    }

    #[AsEventListener]
    public function onMethod(SudoMethodChecking $event): void
    {
        if (str_starts_with($event->user->getUserIdentifier(), 'blocked')) {
            throw new SudoRejectedException('This account is blocked.');
        }
    }
}
