<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\EventListener;

use Derafu\SudoBundle\Attribute\RequiresSudo;
use Derafu\SudoBundle\Contract\SudoManagerInterface;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\ControllerArgumentsEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Enforces `#[RequiresSudo]` on controller actions.
 *
 * Listens to `kernel.controller_arguments` (after Symfony has resolved
 * the controller and its arguments). If the controller method or class
 * carries the `#[RequiresSudo]` attribute and the sudo window has
 * expired, the listener throws `SudoRequiredException` — an
 * `AccessDeniedException` subclass that `SudoRedirectListener` answers
 * with a redirect to the page that confirms the password.
 *
 * Runs at priority 0 (default). If the app needs to override or
 * decorate, it can register its own listener at a higher priority.
 */
#[AsEventListener(event: KernelEvents::CONTROLLER_ARGUMENTS)]
final class SudoCheckListener
{
    public function __construct(
        private readonly SudoManagerInterface $sudoManager
    ) {
    }

    public function __invoke(ControllerArgumentsEvent $event): void
    {
        $attributes = $event->getAttributes();

        if (!isset($attributes[RequiresSudo::class])) {
            return;
        }

        if (!$this->sudoManager->isGranted()) {
            throw new SudoRequiredException();
        }

        // The window slides: each sensitive action starts it again, so whoever
        // keeps working is not asked to confirm every few minutes.
        $this->sudoManager->grant();

    }
}
