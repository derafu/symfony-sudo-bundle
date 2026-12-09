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

use Derafu\SudoBundle\Contract\SudoMethodInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * A method of the application that has nothing to do with the passkeys: a code
 * that it sends to the users whose identifier starts with `code` (always the
 * same one, in the tests). The challenge is the place where it was sent, and
 * each challenge is answered once.
 */
final class CodeMethod implements SudoMethodInterface
{
    public const string CODE = '246810';

    private const string SESSION_KEY = '_tests.code_sent';

    public function __construct(
        private readonly RequestStack $requestStack,
    ) {
    }

    public function name(): string
    {
        return 'code';
    }

    public function label(): string
    {
        return 'Send me a code';
    }

    public function isAvailableFor(UserInterface $user): bool
    {
        return str_starts_with($user->getUserIdentifier(), 'code');
    }

    public function challenge(UserInterface $user): array
    {
        $this->requestStack->getSession()->set(self::SESSION_KEY, true);

        return ['sent_to' => 'email'];
    }

    public function verify(UserInterface $user, string $response): bool
    {
        $sent = $this->requestStack->getSession()->remove(self::SESSION_KEY);

        return $sent === true && $this->isAvailableFor($user) && $response === self::CODE;
    }
}
