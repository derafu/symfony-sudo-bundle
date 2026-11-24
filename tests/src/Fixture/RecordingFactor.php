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
 * A factor of the tests that remembers the values that it was asked to verify.
 */
final class RecordingFactor implements SudoFactorInterface
{
    /**
     * @var list<string>
     */
    public array $verified = [];

    /**
     * @param non-empty-string $name
     */
    public function __construct(
        private readonly string $name,
        private readonly bool $required,
        private readonly string $right,
    ) {
    }

    public function name(): string
    {
        return $this->name;
    }

    public function label(): string
    {
        return $this->name;
    }

    public function options(): array
    {
        return [];
    }

    public function isRequiredFor(UserInterface $user): bool
    {
        return $this->required;
    }

    public function verify(UserInterface $user, string $value): bool
    {
        $this->verified[] = $value;

        return $value === $this->right;
    }
}
