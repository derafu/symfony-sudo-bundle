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

use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Manages the "sudo mode" window for sensitive operations.
 *
 * Sudo mode is a time-limited elevated state that proves the user
 * recently proved their identity in this session: by completing a login, by
 * confirming their password or with a method such as a passkey
 * ({@see SudoMethodInterface}). It belongs to that user (another user in the
 * same session, as when impersonating, does not have it) and it is tracked
 * per-session — no database column required.
 *
 * Typical flow:
 *
 *   1. User clicks "Delete account" → controller has `#[RequiresSudo]`.
 *   2. `SudoCheckListener` fires → `isGranted()` returns false →
 *      throws `SudoRequiredException`.
 *   3. The bundle catches the exception → redirects to the page of sudo mode.
 *   4. User submits the password → controller calls
 *      `confirmPassword($user, $plain)`; or answers a method (a passkey) →
 *      controller calls `confirmWith($user, $method, $response)`.
 *   5. On success: sudo timestamp refreshed → redirect back with a GET, to
 *      the action if it was a GET and to a page where the user can send it
 *      again if it was not (a request that is not a GET is never repeated).
 *   6. The action proceeds when it is sent again, because `isGranted()` returns
 *      true.
 */
interface SudoManagerInterface
{
    /**
     * True when the current user proved their identity in this session
     * within the configured TTL window (counted from the last proof). False when expired, not set, when
     * the proof is of another user, or when there is no session (CLI, tests).
     */
    public function isGranted(): bool;

    /**
     * Records that the current user proves their identity now. Called
     * automatically by `confirmPassword()` and `confirmWith()` on success, by the
     * `SudoOnLoginListener` when a login completes and by the
     * `SudoCheckListener` on each action that requires sudo (the window slides).
     * It does nothing without a session or without a user.
     */
    public function grant(): void;

    /**
     * The seconds that sudo mode has left for the current user: 0 when it has
     * none (never granted, expired, the proof is of another user, or there is no
     * session). It does not start the window again.
     */
    public function remaining(): int;

    /**
     * Verifies the plain password against the user's hashed password.
     *
     * `$factors` is what else the user sent (by name, for example `totp`): the manager does not read it, it
     * gives it to the listeners of the event.
     *
     * @param array<string, string> $factors
     *
     * Before checking the password it dispatches
     * {@see \Derafu\SudoBundle\Event\SudoPasswordChecking}: a
     * listener rejects the attempt by throwing an exception (the one of a wrong
     * factor is {@see \Derafu\SudoBundle\Exception\InvalidSudoCredentialsException}).
     *
     * On success: calls {@see grant()} to refresh the sudo window and
     * dispatches {@see \Derafu\SudoBundle\Event\SudoPasswordConfirmed}.
     * On failure: dispatches
     * {@see \Derafu\SudoBundle\Event\SudoPasswordFailed} and throws
     * {@see \Derafu\SudoBundle\Exception\InvalidSudoCredentialsException}.
     */
    public function confirmPassword(
        UserInterface&PasswordAuthenticatedUserInterface $user,
        string $plainPassword,
        array $factors = []
    ): void;

    /**
     * Verifies the answer that the browser gave to the challenge of a method
     * ({@see SudoMethodInterface}), instead of the password and its factors.
     *
     * Before verifying it, it dispatches
     * {@see \Derafu\SudoBundle\Event\SudoMethodChecking}: a listener rejects the
     * attempt by throwing an exception.
     *
     * On success: calls {@see grant()} and dispatches
     * {@see \Derafu\SudoBundle\Event\SudoMethodConfirmed}.
     * On failure (the answer is not right, or there is no method with that
     * name): dispatches
     * {@see \Derafu\SudoBundle\Event\SudoMethodFailed} and throws
     * {@see \Derafu\SudoBundle\Exception\InvalidSudoCredentialsException}.
     *
     * @param non-empty-string $method The name of the method.
     */
    public function confirmWith(UserInterface $user, string $method, string $response): void;
}
