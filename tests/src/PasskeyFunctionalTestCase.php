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

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;

/**
 * Sudo mode confirmed with a passkey, the way the script of the method does it:
 * it asks for the challenge, and sends the answer with the token of the status.
 */
abstract class PasskeyFunctionalTestCase extends FunctionalTestCase
{
    protected const string SUDO_KEY = '_derafu_sudo.granted';

    protected const string CHALLENGE = '/auth/sudo/method/passkey/challenge';

    protected const string CONFIRM = '/auth/sudo/method/passkey/confirm';

    protected const string WRONG = 'Your identity could not be confirmed.';

    /**
     * A session of a user that has logged in, without the sudo mode of the login.
     */
    protected function openSession(string $user): Session
    {
        $session = $this->newSession();
        $this->call('GET', '/protected', $user, $session);
        $session->remove(self::SUDO_KEY);

        return $session;
    }

    /**
     * @return array<string, mixed>
     */
    protected function sudoStatus(?string $user, Session $session): array
    {
        return $this->decode($this->call('GET', '/auth/sudo/status', $user, $session, server: ['HTTP_ACCEPT' => 'application/json']));
    }

    /**
     * Asks for the challenge, as the script of the method does.
     *
     * @return array<string, mixed>
     */
    protected function challenge(?string $user, Session $session): array
    {
        $response = $this->call('GET', self::CHALLENGE, $user, $session, server: ['HTTP_ACCEPT' => 'application/json']);
        $this->assertStatus(200, $response);

        return $this->decode($response);
    }

    /**
     * Sends the answer the way the script of the dialog does: with the token of
     * the status.
     */
    protected function confirmWith(?string $user, Session $session, string $answer): Response
    {
        return $this->call('POST', self::CONFIRM, $user, $session, ['response' => $answer, '_csrf_token' => $this->token($user, $session)], ['HTTP_ACCEPT' => 'application/json']);
    }

    protected function token(?string $user, Session $session): string
    {
        $csrf = $this->sudoStatus($user, $session)['csrf'];
        $this->assertIsArray($csrf);
        $this->assertIsString($csrf['token']);

        return $csrf['token'];
    }

    protected function assertRejected(Response $response, ?string $user, Session $session, string $context = ''): void
    {
        $this->assertStatus(422, $response, $context);
        $this->assertSame(self::WRONG, $this->decode($response)['error'], $context);
        if ($user !== null) {
            $this->assertHasNoSudo($user, $session, $context);
        }
    }

    /**
     * @return array<string, mixed>
     */
    protected function decode(Response $response): array
    {
        $data = json_decode((string) $response->getContent(), true);
        $this->assertIsArray($data, (string) $response->getContent());

        /** @var array<string, mixed> $data */
        return $data;
    }
}
