<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\Contract;

/**
 * A user that has a value that never changes, to tell who has sudo mode.
 *
 * Sudo mode belongs to one user. By default the bundle tells them apart by
 * `getUserIdentifier()`, which for many applications is an email that the user
 * can edit. When the application keeps the session of a user whose identifier
 * changes (the user implements `EquatableInterface` by id), the user implements
 * this interface to keep sudo mode through the change.
 */
interface SudoSubjectInterface
{
    /**
     * An id of the user that is the same for the whole life of the user.
     *
     * @return non-empty-string
     */
    public function getSudoSubjectId(): string;
}
