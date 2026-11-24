<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle\EventListener;

use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Event\SudoPasswordConfirmed;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use Derafu\SudoBundle\Service\SudoSubject;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Limits how many times the password can be tried to confirm sudo mode.
 *
 * Every attempt is counted before the password is checked, so attempts made
 * at the same time cannot get around the limit. The count is per user (not per
 * IP: whoever uses a stolen session may come from anywhere), by the same
 * identity as sudo mode ({@see SudoSubject}), so it does not start again when the
 * identifier of the user changes. It is cleared when the password is right. The
 * limit is `derafu_sudo.attempts`.
 */
final class SudoThrottleListener
{
    public function __construct(
        #[Autowire(service: 'limiter.derafu_sudo')]
        private readonly RateLimiterFactoryInterface $limiter
    ) {
    }

    #[AsEventListener]
    public function onChecking(SudoPasswordChecking $event): void
    {
        $limit = $this->limiter
            ->create(SudoSubject::of($event->user))
            ->consume()
        ;

        if (!$limit->isAccepted()) {
            throw TooManySudoAttemptsException::retryAt($limit->getRetryAfter());
        }
    }

    #[AsEventListener]
    public function onConfirmed(SudoPasswordConfirmed $event): void
    {
        $this->limiter->create(SudoSubject::of($event->user))->reset();
    }
}
