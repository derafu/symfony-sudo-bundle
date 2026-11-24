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

use Derafu\SudoBundle\Contract\SudoSubjectInterface;

/**
 * The same user, that also tells sudo mode its id.
 */
final class StableIdUser extends EquatableUser implements SudoSubjectInterface
{
    /**
     * @return non-empty-string
     */
    public function getSudoSubjectId(): string
    {
        return $this->id;
    }
}
