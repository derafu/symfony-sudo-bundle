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

use Derafu\SudoBundle\Contract\SudoManagerInterface;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Security\Core\Authentication\Token\RememberMeToken;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

/**
 * Grants sudo mode when a login completes.
 *
 * Logging in proves the identity of the user, with any authenticator (password,
 * magic link, SSO...), so the user is not asked to confirm again right away.
 * The login method does not change that: whoever controls the email already
 * gets in with a magic link or by resetting the password.
 *
 * There are two cases that prove nothing at that moment:
 *
 *   - The first step of a login with two-factor authentication (password, magic
 *     link...): its `LoginSuccessEvent` carries a `TwoFactorToken` and the user
 *     is not authenticated yet. Sudo is granted when the second step (the code)
 *     completes.
 *   - The session restored from the remember-me cookie: it comes from a cookie
 *     that was issued long ago.
 */
#[AsEventListener]
final class SudoOnLoginListener
{
    public function __construct(
        private readonly SudoManagerInterface $sudoManager
    ) {
    }

    public function __invoke(LoginSuccessEvent $event): void
    {
        // The code of the second factor is still missing.
        if ($event->getAuthenticatedToken() instanceof TwoFactorTokenInterface) {
            return;
        }

        // The session restored from the remember-me cookie proves nothing now.
        if ($event->getAuthenticatedToken() instanceof RememberMeToken) {
            return;
        }

        $this->sudoManager->grant();
    }
}
