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

use Derafu\SudoBundle\Contract\SudoFactorInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * A second factor of the application that has nothing to do with scheb: the
 * users whose identifier starts with `pin` have the PIN `4321`.
 */
final class PinFactor implements SudoFactorInterface
{
    public const string PIN = '4321';

    public function name(): string
    {
        return 'pin';
    }

    public function label(): string
    {
        return 'PIN';
    }

    public function options(): array
    {
        return ['type' => 'password', 'autocomplete' => 'off'];
    }

    public function isRequiredFor(UserInterface $user): bool
    {
        return str_starts_with($user->getUserIdentifier(), 'pin');
    }

    public function verify(UserInterface $user, string $value): bool
    {
        return $value === self::PIN;
    }
}
