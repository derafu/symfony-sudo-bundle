<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\TestsSudoBundle\Fixture;

use Derafu\FormBundle\DerafuFormBundle;
use Derafu\SudoBundle\DerafuSudoBundle;
use Derafu\TranslationBundle\DerafuTranslationBundle;
use Psr\Log\NullLogger;
use Scheb\TwoFactorBundle\SchebTwoFactorBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Http\Authenticator\Token\PostAuthenticationToken;
use Webauthn\Bundle\WebauthnBundle;

/**
 * A minimal application with the sudo bundle and what it needs: a firewall with
 * two logins (a header, and a link with no password), the remember-me cookie, the
 * impersonation, the two-factor authentication and the passkeys, and some routes
 * that ask for sudo mode. It is what the functional tests run.
 */
final class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    /**
     * @param array<string, mixed> $bundleConfig The options of `derafu_sudo` that the application sets.
     * @param array<string, mixed> $framework The options of `framework` that the application sets besides its own.
     * @param bool $debug Debug mode: AssetMapper serves the assets, as the browser tests need.
     * @param string $mountPath Where the application imports the routes of the bundle ('' for the root).
     * @param bool $passkeys Whether the application has the bundle of the passkeys (`web-auth/webauthn-symfony-bundle`).
     */
    public function __construct(
        private readonly array $bundleConfig = ['login_route' => 'login'],
        private readonly array $framework = [],
        bool $debug = false,
        private readonly string $mountPath = '',
        private readonly bool $passkeys = true,
    ) {
        parent::__construct('test', $debug);
    }

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
        yield new TwigBundle();
        yield new SchebTwoFactorBundle();
        if ($this->passkeys) {
            yield new WebauthnBundle();
        }
        yield new DerafuFormBundle();
        yield new DerafuTranslationBundle();
        yield new DerafuSudoBundle();
    }

    public function getProjectDir(): string
    {
        return dirname(__DIR__, 3);
    }

    public function getCacheDir(): string
    {
        return self::workDir() . '/cache/' . md5(serialize([$this->bundleConfig, $this->framework, $this->debug, $this->mountPath, $this->passkeys]));
    }

    public function getLogDir(): string
    {
        return self::workDir() . '/log';
    }

    /**
     * Where the cache of the tests lives: outside of the repository, one
     * directory for each run.
     */
    public static function workDir(): string
    {
        return sys_get_temp_dir() . '/derafu-sudo-functional-' . getmypid();
    }

    protected function configureContainer(ContainerBuilder $container, LoaderInterface $loader): void
    {
        /** @var array<string, mixed> $framework */
        $framework = array_replace_recursive([
            'secret' => 'test',
            'test' => true,
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
            'http_method_override' => false,
            'csrf_protection' => true,
            // The limit of attempts counts under a lock, as in a real application.
            'lock' => 'in-memory',
        ], $this->framework);
        $container->loadFromExtension('framework', $framework);

        $container->loadFromExtension('security', [
            // The cheapest cost, so the tests that check a password are fast.
            'password_hashers' => [PasswordAuthenticatedUserInterface::class => ['algorithm' => 'bcrypt', 'cost' => 4]],
            'providers' => ['users' => ['id' => UserProvider::class]],
            'firewalls' => [
                'main' => [
                    'provider' => 'users',
                    'custom_authenticators' => [HeaderAuthenticator::class, LinkAuthenticator::class],
                    // The cookie of every login, to test the session that it restores.
                    'remember_me' => ['secret' => 'test-secret', 'always_remember_me' => true],
                    // The impersonation of a user by another one.
                    'switch_user' => true,
                    'two_factor' => ['auth_form_path' => 'two_factor_login', 'check_path' => 'two_factor_check'],
                ],
            ],
            'role_hierarchy' => ['ROLE_USER' => ['ROLE_ALLOWED_TO_SWITCH']],
        ]);

        $container->loadFromExtension('scheb_two_factor', [
            'security_tokens' => [PostAuthenticationToken::class],
            'totp' => ['enabled' => true, 'server_name' => 'test'],
        ]);

        if ($this->passkeys) {
            $container->loadFromExtension('webauthn', [
                'credential_repository' => PasskeyRepository::class,
                'user_repository' => PasskeyUserRepository::class,
                // The origins of the passkeys: the one of the functional tests and
                // the one of the server of the browser tests.
                'allowed_origins' => ['https://localhost', 'http://localhost:8765'],
            ]);
        }

        $container->loadFromExtension('twig', ['default_path' => $this->getProjectDir() . '/tests/fixtures/templates']);
        $container->loadFromExtension('derafu_sudo', $this->bundleConfig);

        $container->register(UserProvider::class, UserProvider::class)->setPublic(true);
        $container->register(PasskeyRepository::class, PasskeyRepository::class)->setPublic(true);
        $container->register(PasskeyUserRepository::class, PasskeyUserRepository::class)->setPublic(true);
        $container->register(MethodEventsRecorder::class, MethodEventsRecorder::class)->setAutoconfigured(true)->setPublic(true);
        $container->register(PinFactor::class, PinFactor::class)->setAutoconfigured(true);
        $container->register(BrowserController::class, BrowserController::class)->setAutowired(true)->setAutoconfigured(true)->setPublic(true);
        $container->register(HeaderAuthenticator::class, HeaderAuthenticator::class);
        $container->register(LinkAuthenticator::class, LinkAuthenticator::class);
        $container->register(BlockedUserListener::class, BlockedUserListener::class)->setAutoconfigured(true);
        // The 404 and the like that the tests provoke on purpose are not written to the output.
        $container->register('logger', NullLogger::class);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->import('@DerafuSudoBundle/resources/config/routes.yaml')->prefix($this->mountPath);
        $routes->import(__DIR__ . '/ProtectedController.php', 'attribute');
        $routes->import(__DIR__ . '/PageController.php', 'attribute');
        $routes->import(__DIR__ . '/BrowserController.php', 'attribute');
        // A route whose controller is a service id and not a class, as an
        // application can declare it.
        $routes->add('service_controller', '/service-controller')->controller('app.service_controller::save')->methods(['POST']);
    }
}
