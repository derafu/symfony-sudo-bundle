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

use Derafu\SudoBundle\Contract\SudoFactorInterface;
use Derafu\SudoBundle\Event\SudoFactorFailed;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Symfony\Component\DependencyInjection\Attribute\AutowireIterator;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Asks for the second factors that the user needs to confirm sudo mode.
 *
 * Each factor reads its value from the factors of the event, by its name. It
 * runs after the lock of the account and the limit of attempts, so a wrong value
 * counts as an attempt. It rejects with the same exception as a wrong password,
 * before the password is checked, so the answer does not tell which of the two
 * was wrong.
 *
 * A wrong (or missing) factor dispatches {@see SudoFactorFailed}, and not
 * {@see \Derafu\SudoBundle\Event\SudoPasswordFailed}: the password is not checked.
 */
final class SudoFactorsListener
{
    /**
     * @param iterable<SudoFactorInterface> $factors
     */
    public function __construct(
        #[AutowireIterator('derafu_sudo.factor')]
        private readonly iterable $factors,
        private readonly EventDispatcherInterface $eventDispatcher,
    ) {
    }

    #[AsEventListener(priority: -10)]
    public function __invoke(SudoPasswordChecking $event): void
    {
        foreach ($this->factors as $factor) {
            if (!$factor->isRequiredFor($event->user)) {
                continue;
            }

            $value = $event->factors[$factor->name()] ?? '';

            if ($value === '' || !$factor->verify($event->user, $value)) {
                $this->eventDispatcher->dispatch(new SudoFactorFailed($event->user, $factor->name()));

                throw new InvalidSudoCredentialsException();
            }
        }
    }
}
