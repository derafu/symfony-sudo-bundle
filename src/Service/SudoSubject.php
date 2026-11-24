<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Service;

use Derafu\SudoBundle\Contract\SudoSubjectInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Who a user is for sudo mode.
 *
 * Sudo mode and the count of attempts to confirm it belong to the same one: the
 * stable id of the user when they have it ({@see SudoSubjectInterface}), and
 * their identifier when they do not.
 */
final class SudoSubject
{
    public static function of(UserInterface $user): string
    {
        return $user instanceof SudoSubjectInterface
            ? $user->getSudoSubjectId()
            : $user->getUserIdentifier();
    }
}
