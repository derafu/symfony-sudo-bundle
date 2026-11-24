<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Twig;

use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * The function `sudo_guard()` of the layout: where the script that keeps sudo
 * mode while a form is filled goes.
 *
 * It only leaves a marker (and only for a user that is logged in). The listener
 * that answers the page ({@see SudoGuardListener}) decides if there is a form to
 * guard: it puts the script in the marker, or takes the marker out. A page
 * without a form that sends to an action that asks for sudo mode has no script.
 */
final class SudoGuardExtension extends AbstractExtension
{
    public function __construct(
        private readonly TokenStorageInterface $tokenStorage,
    ) {
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('sudo_guard', $this->guard(...), ['is_safe' => ['html']])];
    }

    public function guard(): string
    {
        return $this->tokenStorage->getToken()?->getUser() === null ? '' : SudoGuardListener::MARKER;
    }
}
