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

use Symfony\Component\Security\Core\User\UserInterface;

/**
 * A way to confirm sudo mode instead of the password (and its second factors):
 * a passkey, for example.
 *
 * The confirmation has two steps that happen in the browser: the page asks for
 * a challenge ({@see challenge()}), a script of the browser answers it, and the
 * answer is verified ({@see verify()}). Every service that implements it is used,
 * with no configuration. The bundle gives one for the passkeys when
 * `web-auth/webauthn-symfony-bundle` is installed.
 *
 * The page offers the method to the users for whom {@see isAvailableFor()} is
 * true. A user without a password can confirm sudo mode with a method.
 */
interface SudoMethodInterface
{
    /**
     * The name of the method in the routes and in the scripts of the browser.
     * It is made of lowercase letters, digits and `-`.
     *
     * @return non-empty-string
     */
    public function name(): string;

    /**
     * The text of the button that confirms with the method, translated with the
     * domain `sudo`.
     */
    public function label(): string;

    /**
     * Whether this user can confirm sudo mode with the method (for example, they
     * have a passkey).
     */
    public function isAvailableFor(UserInterface $user): bool;

    /**
     * What the browser needs to answer: it is sent to the script of the method as
     * JSON. The method keeps what it needs to verify the answer. It is only asked
     * for a user for whom the method is available.
     *
     * @return array<string, mixed>
     */
    public function challenge(UserInterface $user): array;

    /**
     * Whether the answer of the browser proves that the user is who they say. It
     * accepts each challenge once at most: a second answer to the same challenge
     * is rejected, and so is any answer of a user for whom the method is not
     * available.
     */
    public function verify(UserInterface $user, string $response): bool;
}
