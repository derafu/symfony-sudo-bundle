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
use Derafu\SudoBundle\Event\SudoMethodConfirmed;
use Derafu\SudoBundle\Event\SudoMethodFailed;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * What an application that counts the attempts with a method hears: each event,
 * with the identifier of its user and the name of the method.
 */
final class MethodEventsRecorder
{
    /**
     * @var list<array{string, string, string}> The class of the event, the user and the method.
     */
    public array $events = [];

    #[AsEventListener]
    public function onChecking(SudoMethodChecking $event): void
    {
        $this->events[] = [$event::class, $event->user->getUserIdentifier(), $event->method];
    }

    #[AsEventListener]
    public function onFailed(SudoMethodFailed $event): void
    {
        $this->events[] = [$event::class, $event->user->getUserIdentifier(), $event->method];
    }

    #[AsEventListener]
    public function onConfirmed(SudoMethodConfirmed $event): void
    {
        $this->events[] = [$event::class, $event->user->getUserIdentifier(), $event->method];
    }
}
