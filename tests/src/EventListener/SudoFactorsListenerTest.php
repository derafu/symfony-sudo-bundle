<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\EventListener;

use Derafu\SudoBundle\Contract\SudoFactorInterface;
use Derafu\SudoBundle\Event\SudoFactorFailed;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\EventListener\SudoFactorsListener;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\TestsSudoBundle\Fixture\RecordingFactor;
use Derafu\TestsSudoBundle\Fixture\User;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;

#[CoversClass(SudoFactorsListener::class)]
#[UsesClass(SudoFactorFailed::class)]
#[UsesClass(SudoPasswordChecking::class)]
#[UsesClass(InvalidSudoCredentialsException::class)]
final class SudoFactorsListenerTest extends TestCase
{
    private EventDispatcher $dispatcher;

    /**
     * @var list<SudoFactorFailed>
     */
    private array $failed = [];

    protected function setUp(): void
    {
        $this->failed = [];
        $this->dispatcher = new EventDispatcher();
        $this->dispatcher->addListener(SudoFactorFailed::class, function (SudoFactorFailed $event): void {
            $this->failed[] = $event;
        });
    }

    public function testAcceptsTheRightValue(): void
    {
        $factor = $this->factor('pin', required: true, right: '1234');

        $this->listener($factor)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '1234']));

        $this->assertSame(['1234'], $factor->verified);
    }

    public function testRejectsAWrongValue(): void
    {
        $factor = $this->factor('pin', required: true, right: '1234');

        $this->expectException(InvalidSudoCredentialsException::class);

        $this->listener($factor)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '0000']));
    }

    public function testRejectsAMissingValueWithoutAskingTheFactor(): void
    {
        $factor = $this->factor('pin', required: true, right: '1234');

        try {
            $this->listener($factor)(new SudoPasswordChecking(new User('a@example.com')));
            $this->fail('A missing value must be rejected.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertSame([], $factor->verified);
        }
    }

    public function testRejectsAnEmptyValueWithoutAskingTheFactor(): void
    {
        $factor = $this->factor('pin', required: true, right: '1234');

        try {
            $this->listener($factor)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '']));
            $this->fail('An empty value must be rejected.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertSame([], $factor->verified);
        }
    }

    public function testReadsTheValueOfEachFactorByItsName(): void
    {
        $pin = $this->factor('pin', required: true, right: '1234');
        $code = $this->factor('code', required: true, right: '999');

        // The value of one factor is not accepted by the other.
        try {
            $this->listener($pin, $code)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '999', 'code' => '1234']));
            $this->fail('The values are swapped.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertSame(['999'], $pin->verified);
        }
    }

    public function testEveryRequiredFactorMustBeRight(): void
    {
        $pin = $this->factor('pin', required: true, right: '1234');
        $code = $this->factor('code', required: true, right: '999');

        try {
            $this->listener($pin, $code)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '1234', 'code' => '000']));
            $this->fail('The second factor is wrong.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertSame(['1234'], $pin->verified);
            $this->assertSame(['000'], $code->verified);
        }

        $this->listener($pin, $code)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '1234', 'code' => '999']));
    }

    public function testDoesNotAskForTheFactorsThatTheUserDoesNotNeed(): void
    {
        $factor = $this->factor('pin', required: false, right: '1234');

        $this->listener($factor)(new SudoPasswordChecking(new User('a@example.com')));

        $this->assertSame([], $factor->verified);
    }

    public function testAWrongValueDispatchesTheEventOfTheFactor(): void
    {
        $user = new User('a@example.com');

        try {
            $this->listener($this->factor('pin', required: true, right: '1234'))(new SudoPasswordChecking($user, ['pin' => '0000']));
            $this->fail('A wrong value must be rejected.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertCount(1, $this->failed);
            $this->assertSame($user, $this->failed[0]->user);
            $this->assertSame('pin', $this->failed[0]->factor);
        }
    }

    public function testAMissingValueAndAnEmptyOneDispatchTheEventToo(): void
    {
        foreach ([[], ['pin' => '']] as $factors) {
            try {
                $this->listener($this->factor('pin', required: true, right: '1234'))(new SudoPasswordChecking(new User('a@example.com'), $factors));
                $this->fail('A value that is not there must be rejected.');
            } catch (InvalidSudoCredentialsException) {
            }
        }

        $this->assertCount(2, $this->failed);
    }

    public function testOnlyTheFactorThatFailedIsNamed(): void
    {
        $pin = $this->factor('pin', required: true, right: '1234');
        $code = $this->factor('code', required: true, right: '999');

        try {
            $this->listener($pin, $code)(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '1234', 'code' => '000']));
            $this->fail('The second factor is wrong.');
        } catch (InvalidSudoCredentialsException) {
            $this->assertCount(1, $this->failed);
            $this->assertSame('code', $this->failed[0]->factor);
        }
    }

    public function testNoEventIsDispatchedWhenTheFactorsAreRightOrNotRequired(): void
    {
        $this->listener($this->factor('pin', required: true, right: '1234'))(new SudoPasswordChecking(new User('a@example.com'), ['pin' => '1234']));
        $this->listener($this->factor('pin', required: false, right: '1234'))(new SudoPasswordChecking(new User('a@example.com')));

        $this->assertSame([], $this->failed);
    }

    public function testWithoutFactorsThereIsNothingToAsk(): void
    {
        $this->listener()(new SudoPasswordChecking(new User('a@example.com')));

        $this->addToAssertionCount(1);
    }

    private function listener(SudoFactorInterface ...$factors): SudoFactorsListener
    {
        return new SudoFactorsListener($factors, $this->dispatcher);
    }

    /**
     * @param non-empty-string $name
     */
    private function factor(string $name, bool $required, string $right): RecordingFactor
    {
        return new RecordingFactor($name, $required, $right);
    }
}
