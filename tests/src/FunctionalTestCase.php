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

use Closure;
use Derafu\TestsSudoBundle\Fixture\HeaderAuthenticator;
use Derafu\TestsSudoBundle\Fixture\Kernel;
use Derafu\TestsSudoBundle\Fixture\Passkey;
use Derafu\TestsSudoBundle\Fixture\PasskeyRepository;
use Derafu\TestsSudoBundle\Fixture\PasskeyUserRepository;
use Derafu\TestsSudoBundle\Fixture\PasswordlessUser;
use Derafu\TestsSudoBundle\Fixture\User;
use Derafu\TestsSudoBundle\Fixture\UserProvider;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * What the functional tests have in common: the whole kernel, the users and
 * their passkeys, the requests of a session (with the cookie, so the firewall
 * restores it) and the forms with their CSRF token.
 */
abstract class FunctionalTestCase extends TestCase
{
    protected const string PASSWORD = 'correct horse';

    protected const string SECRET = 'JBSWY3DPEHPK3PXP';

    protected static Kernel $kernel;

    /**
     * The options of `derafu_sudo` that the application of the test sets.
     *
     * @return array<string, mixed>
     */
    protected static function bundleConfig(): array
    {
        return ['login_route' => 'login'];
    }

    /**
     * Where the application imports the routes of the bundle: the root by default.
     */
    protected static function mountPath(): string
    {
        return '';
    }

    public static function setUpBeforeClass(): void
    {
        // Between two requests the kernel resets the session listener of
        // Symfony, which sets `$_SESSION` to an empty array. Defined here,
        // outside the tests, it is part of the global state that PHPUnit saves
        // before each test, and a request does not change it.
        $_SESSION = [];

        (new Filesystem())->remove(Kernel::workDir());
        mkdir(Kernel::workDir(), 0777, true);

        self::$kernel = new Kernel(static::bundleConfig(), mountPath: static::mountPath());
        self::$kernel->boot();
    }

    public static function tearDownAfterClass(): void
    {
        self::$kernel->shutdown();
        (new Filesystem())->remove(Kernel::workDir());
    }

    protected static function service(string $id): object
    {
        $container = self::$kernel->getContainer()->get('test.service_container');

        return $container instanceof ContainerInterface ? $container->get($id) : throw new RuntimeException('There is no test container.');
    }

    /**
     * Creates a user (by its name) and returns the name. With a secret it has
     * the two-factor authentication enabled.
     *
     * @param non-empty-string $name
     * @return non-empty-string
     */
    protected function createUser(string $name, ?string $totpSecret = null): string
    {
        $hasher = self::service(UserPasswordHasherInterface::class);
        $users = self::service(UserProvider::class);
        if (!$hasher instanceof UserPasswordHasherInterface || !$users instanceof UserProvider) {
            throw new RuntimeException('The services of the test are not there.');
        }

        $hashes = new User($name);
        $users->add(new User($name, $hasher->hashPassword($hashes, self::PASSWORD), $totpSecret));

        return $name;
    }

    /**
     * Creates a user that has no password to confirm and returns the name.
     *
     * @param non-empty-string $name
     * @return non-empty-string
     */
    protected function createPasswordlessUser(string $name): string
    {
        $users = self::service(UserProvider::class);
        if (!$users instanceof UserProvider) {
            throw new RuntimeException('The services of the test are not there.');
        }

        $users->add(new PasswordlessUser($name));

        return $name;
    }

    /**
     * A request in a session. The user is logged in by the header the first
     * time; after that the firewall restores it from the session, as it does
     * after a real login. A request without a user is an anonymous one.
     *
     * @param array<string, mixed> $data
     * @param array<string, string> $server
     */
    protected function call(string $method, string $uri, ?string $as, Session $session, array $data = [], array $server = []): Response
    {
        $request = Request::create($uri, $method, $data, [], [], $server);
        $request->setSession($session);
        // Without the cookie of the session the firewall does not restore it.
        $request->cookies->set($session->getName(), $session->getId());
        if ($as !== null && !$session->has('_security_main')) {
            $request->headers->set(HeaderAuthenticator::HEADER, $as);
        }

        $response = self::$kernel->handle($request);
        self::$kernel->terminate($request, $response);

        return $response;
    }

    /**
     * Opens a form page (which gives the CSRF token of the session) and sends
     * the data with its token.
     *
     * The data may be a closure: it is called once the page is open, right
     * before sending it, for the data that expires (a code of two-factor
     * authentication, which is valid for 30 seconds).
     *
     * @param array<string, mixed>|Closure(): array<string, mixed> $data
     */
    protected function submit(string $formUri, string $postUri, ?string $as, Session $session, array|Closure $data): Response
    {
        $page = $this->call('GET', $formUri, $as, $session);

        if (!preg_match('/<input[^>]*name="_csrf_token"[^>]*value="([^"]+)"/', (string) $page->getContent(), $match)
            && !preg_match('/<input[^>]*value="([^"]+)"[^>]*name="_csrf_token"/', (string) $page->getContent(), $match)
        ) {
            throw new RuntimeException('The page ' . $formUri . ' has no CSRF token: ' . $page->getStatusCode());
        }

        $data = $data instanceof Closure ? $data() : $data;

        return $this->call('POST', $postUri, $as, $session, $data + ['_csrf_token' => html_entity_decode($match[1])]);
    }

    /**
     * Gives the user a passkey and returns it.
     *
     * @param non-empty-string $user
     */
    protected function addPasskey(string $user): Passkey
    {
        $users = self::service(PasskeyUserRepository::class);
        $records = self::service(PasskeyRepository::class);
        if (!$users instanceof PasskeyUserRepository || !$records instanceof PasskeyRepository) {
            throw new RuntimeException('The repositories of the passkeys are not there.');
        }

        $entity = $users->findOneByUsername($user) ?? PublicKeyCredentialUserEntity::create($user, 'handle-' . $user, $user);
        $users->add($entity);
        $passkey = Passkey::create($entity->id);
        $records->saveCredentialRecord($passkey->record());

        return $passkey;
    }

    protected function record(Passkey $passkey): CredentialRecord
    {
        $records = self::service(PasskeyRepository::class);
        $this->assertInstanceOf(PasskeyRepository::class, $records);
        $record = $records->findOneByCredentialId($passkey->id);
        $this->assertNotNull($record);

        return $record;
    }

    protected function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /**
     * The code that the authenticator app shows for a secret. It is valid for the
     * 30 seconds of its step and no more (there is no leeway), so a code that is
     * about to expire is not taken: it would expire before the request that
     * checks it, now and then.
     *
     * @param non-empty-string $secret
     */
    protected function totpCode(string $secret): string
    {
        $remaining = 30 - (time() % 30);
        if ($remaining < 3) {
            sleep($remaining + 1);
        }

        return TOTP::createFromSecret($secret, new NativeClock())->now();
    }

    /**
     * Makes the sudo mode of the session older by some seconds, as if that time
     * had passed since the user proved their identity.
     */
    protected function ageSudo(Session $session, int $seconds): void
    {
        $grant = $session->get('_derafu_sudo.granted');
        self::assertIsArray($grant);
        self::assertIsInt($grant['at'] ?? null);
        $grant['at'] -= $seconds;
        $session->set('_derafu_sudo.granted', $grant);
    }

    /**
     * Asserts that the session has sudo mode, asking for a route that requires it.
     */
    protected function assertHasSudo(string $as, Session $session, string $context = ''): void
    {
        $response = $this->call('GET', '/protected', $as, $session);

        $this->assertSame(200, $response->getStatusCode(), trim($context . ' It has no sudo mode.'));
    }

    /**
     * Asserts that the session does not have sudo mode: the route that requires
     * it sends to the page that confirms it.
     */
    protected function assertHasNoSudo(string $as, Session $session, string $context = ''): void
    {
        $response = $this->call('GET', '/protected', $as, $session);

        $this->assertSame(302, $response->getStatusCode(), trim($context . ' It has sudo mode.'));
        $this->assertStringStartsWith('/auth/sudo', (string) $response->headers->get('Location'), $context);
    }

    protected function assertStatus(int $expected, Response $response, string $context = ''): void
    {
        $this->assertSame(
            $expected,
            $response->getStatusCode(),
            trim($context . ' ' . mb_substr(trim((string) preg_replace('/\s+/', ' ', strip_tags((string) $response->getContent()))), 0, 500))
        );
    }

    protected function newSession(): Session
    {
        return new Session(new MockArraySessionStorage());
    }
}
