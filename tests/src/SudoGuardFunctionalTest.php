<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle;

use Derafu\SudoBundle\Controller\SudoController;
use Derafu\SudoBundle\DerafuSudoBundle;
use Derafu\SudoBundle\Event\SudoFactorFailed;
use Derafu\SudoBundle\Event\SudoPasswordChecking;
use Derafu\SudoBundle\Event\SudoPasswordConfirmed;
use Derafu\SudoBundle\Event\SudoPasswordFailed;
use Derafu\SudoBundle\EventListener\SudoCheckListener;
use Derafu\SudoBundle\EventListener\SudoFactorsListener;
use Derafu\SudoBundle\EventListener\SudoGuardListener;
use Derafu\SudoBundle\EventListener\SudoOnLoginListener;
use Derafu\SudoBundle\EventListener\SudoRedirectListener;
use Derafu\SudoBundle\EventListener\SudoThrottleListener;
use Derafu\SudoBundle\Exception\InvalidSudoCredentialsException;
use Derafu\SudoBundle\Exception\SudoRejectedException;
use Derafu\SudoBundle\Exception\SudoRequiredException;
use Derafu\SudoBundle\Exception\TooManySudoAttemptsException;
use Derafu\SudoBundle\Factor\TotpFactor;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoSubject;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\SudoBundle\Twig\SudoGuardExtension;
use PHPUnit\Framework\Attributes\CoversClass;

/**
 * `sudo_guard()` in the layout and the listener that answers the page: the script
 * of the guard is in the pages that have a form that sends to an action that asks
 * for sudo mode, even if the page does not ask for it, and in no other.
 */
#[CoversClass(DerafuSudoBundle::class)]
#[CoversClass(SudoTarget::class)]
#[CoversClass(SudoGuardListener::class)]
#[CoversClass(SudoSubject::class)]
#[CoversClass(SudoFactorFailed::class)]
#[CoversClass(SudoGuardExtension::class)]
#[CoversClass(SudoController::class)]
#[CoversClass(SudoManager::class)]
#[CoversClass(SudoCheckListener::class)]
#[CoversClass(SudoOnLoginListener::class)]
#[CoversClass(SudoRedirectListener::class)]
#[CoversClass(SudoThrottleListener::class)]
#[CoversClass(SudoFactorsListener::class)]
#[CoversClass(TotpFactor::class)]
#[CoversClass(SudoPasswordChecking::class)]
#[CoversClass(SudoPasswordConfirmed::class)]
#[CoversClass(SudoPasswordFailed::class)]
#[CoversClass(InvalidSudoCredentialsException::class)]
#[CoversClass(SudoRejectedException::class)]
#[CoversClass(SudoRequiredException::class)]
#[CoversClass(TooManySudoAttemptsException::class)]
final class SudoGuardFunctionalTest extends FunctionalTestCase
{
    private const string SCRIPT = '#<script type="module" src="/assets/@derafu/sudo/sudo-guard-[^"]+\.js" data-sudo-status="/auth/sudo/status"></script>#';

    public function testAPageThatDoesNotAskForSudoModeButHasAFormThatSendsToAnActionThatDoesHasTheScript(): void
    {
        $user = $this->createUser('profile');

        $page = $this->call('GET', '/profile', $user, $this->newSession());

        $this->assertStatus(200, $page);
        $this->assertMatchesRegularExpression(self::SCRIPT, (string) $page->getContent());
    }

    public function testTheServerMarksTheFormsThatSendToAnActionThatAsksForSudoMode(): void
    {
        $user = $this->createUser('marks');

        $content = (string) $this->call('GET', '/profile', $user, $this->newSession())->getContent();

        // The password. Not the logout, the name, the search (GET), and the one that its author marked off.
        // The one that deletes with _method is not: this application does not accept that field.
        $this->assertSame(1, preg_match_all('#<form method="POST" action="/profile/password" data-sudo-guard>#', $content));
        $this->assertSame(1, substr_count($content, ' data-sudo-guard>'));
        $this->assertStringContainsString('<form method="POST" action="/logout-demo">', $content);
        $this->assertStringContainsString('<form method="POST" action="/profile/name">', $content);
        $this->assertStringContainsString('<form method="POST" action="/profile/password" data-sudo-guard="off">', $content);
    }

    public function testAPageThatAsksForSudoModeHasTheScriptToo(): void
    {
        $user = $this->createUser('demo');

        $page = $this->call('GET', '/demo', $user, $this->newSession());

        $this->assertMatchesRegularExpression(self::SCRIPT, (string) $page->getContent());
        $this->assertStringContainsString('<form method="POST" action="/demo" enctype="multipart/form-data" data-sudo-guard>', (string) $page->getContent());
    }

    public function testAPageWithoutFormsThatSendToAnActionThatAsksForSudoModeHasNoScript(): void
    {
        $user = $this->createUser('nosensitive');

        foreach (['/plain', '/only-logout'] as $path) {
            $page = $this->call('GET', $path, $user, $this->newSession());

            $this->assertStatus(200, $page);
            $this->assertStringNotContainsString('<script', (string) $page->getContent(), $path);
        }
    }

    public function testTheMarkerNeverReachesThePage(): void
    {
        $user = $this->createUser('nomarker');

        foreach (['/profile', '/plain', '/demo'] as $path) {
            $this->assertStringNotContainsString('derafu-sudo-guard', (string) $this->call('GET', $path, $user, $this->newSession())->getContent(), $path);
        }
    }

    public function testAPageForSomeoneWhoIsNotLoggedInHasNoScriptAndNoMarker(): void
    {
        $page = $this->call('GET', '/plain', null, $this->newSession());

        $this->assertStatus(200, $page);
        $this->assertStringNotContainsString('<script', (string) $page->getContent());
        $this->assertStringNotContainsString('derafu-sudo-guard', (string) $page->getContent());
    }

    public function testThePageThatSendsToConfirmHasNoScript(): void
    {
        $user = $this->createUser('expired');
        $session = $this->newSession();
        $this->call('GET', '/plain', $user, $session);
        $session->remove('_derafu_sudo.granted');

        $response = $this->call('GET', '/demo', $user, $session);

        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringNotContainsString('<script type="module"', (string) $response->getContent());
    }

    public function testTheScriptIsAnAssetThatTheBundlePublishes(): void
    {
        $assets = self::service('asset_mapper');

        $this->assertInstanceOf(\Symfony\Component\AssetMapper\AssetMapperInterface::class, $assets);
        $asset = $assets->getAsset('@derafu/sudo/sudo-guard.js');
        $this->assertNotNull($asset);
        $this->assertStringContainsString('data-sudo-guard', file_get_contents($asset->sourcePath) ?: '');
    }
}
