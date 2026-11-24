<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Factor;

use Derafu\SudoBundle\Contract\SudoFactorInterface;
use Scheb\TwoFactorBundle\Model\Totp\TwoFactorInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Totp\TotpAuthenticatorInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The code of the authenticator app, for the users that have it enabled with
 * `scheb/2fa-totp`.
 */
final class TotpFactor implements SudoFactorInterface
{
    public function __construct(
        private readonly TotpAuthenticatorInterface $totpAuthenticator
    ) {
    }

    public function name(): string
    {
        return 'totp';
    }

    public function label(): string
    {
        return 'Verification code';
    }

    public function options(): array
    {
        return [
            'input_group_prepend_icon' => 'fa-solid fa-shield-halved',
            'autocomplete' => 'one-time-code',
        ];
    }

    public function isRequiredFor(UserInterface $user): bool
    {
        return $user instanceof TwoFactorInterface && $user->isTotpAuthenticationEnabled();
    }

    public function verify(UserInterface $user, string $value): bool
    {
        return $user instanceof TwoFactorInterface && $this->totpAuthenticator->checkCode($user, $value);
    }
}
