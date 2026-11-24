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
 * A second factor that the page of sudo mode asks for besides the password.
 *
 * The application implements it for the factors that it has (a PIN, a code sent
 * by SMS, a security key...). Every service that implements it is used, with no
 * configuration. The bundle gives one for the authenticator apps when
 * `scheb/2fa-totp` is installed.
 *
 * For each factor that is required for the user, the page adds a field named
 * {@see name()} and the attempt is rejected, before the password is checked,
 * unless {@see verify()} accepts the value.
 *
 * What counts a wrong attempt:
 *
 *   - The limit of attempts counts every attempt, before anything is checked, and
 *     the count is cleared when the user confirms.
 *   - {@see \Derafu\SudoBundle\Event\SudoFactorFailed} is dispatched when a
 *     factor is wrong or was not given. The password is not checked then, so
 *     {@see \Derafu\SudoBundle\Event\SudoPasswordFailed} is not dispatched.
 */
interface SudoFactorInterface
{
    /**
     * The name of the field of the form, and the key of the value in the factors
     * of {@see \Derafu\SudoBundle\Event\SudoPasswordChecking}.
     *
     * @return non-empty-string
     */
    public function name(): string;

    /**
     * The title of the field, translated with the domain `sudo-forms`.
     */
    public function label(): string;

    /**
     * The options of the control of the field (`type`, `autocomplete`,
     * `input_group_prepend_icon`...), as in the UI schema of the form.
     *
     * @return array<string, mixed>
     */
    public function options(): array;

    /**
     * Whether this user has to give the factor.
     */
    public function isRequiredFor(UserInterface $user): bool;

    /**
     * Whether the value that the user gave is right. It is never empty.
     */
    public function verify(UserInterface $user, string $value): bool;
}
