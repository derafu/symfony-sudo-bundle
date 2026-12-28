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
use Derafu\SudoBundle\Factor\TotpFactor;
use Derafu\SudoBundle\Method\PasskeyMethod;
use Derafu\SudoBundle\Service\SudoManager;
use Derafu\SudoBundle\Service\SudoTarget;
use Derafu\TestsSudoBundle\Fixture\CodeMethod;
use Derafu\TestsSudoBundle\Fixture\Kernel;
use Derafu\TestsSudoBundle\Fixture\PinFactor;
use LogicException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use ReflectionProperty;
use Symfony\Component\AssetMapper\AssetMapperInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\RateLimiter\Storage\CacheStorage;

/**
 * Boots the bundle in a real application with the configuration of each case.
 */
#[CoversClass(DerafuSudoBundle::class)]
#[UsesClass(SudoTarget::class)]
#[UsesClass(SudoController::class)]
#[UsesClass(SudoManager::class)]
#[UsesClass(TotpFactor::class)]
#[UsesClass(PasskeyMethod::class)]
final class SudoBundleTest extends TestCase
{
    /** @var array<array-key, mixed> */
    private array $environment;

    /** @var array<array-key, mixed> */
    private array $server;

    private string|false $shellVerbosity;

    protected function setUp(): void
    {
        $this->environment = $_ENV;
        $this->server = $_SERVER;
        $this->shellVerbosity = getenv('SHELL_VERBOSITY');
        (new Filesystem())->remove(Kernel::workDir());
        mkdir(Kernel::workDir(), 0777, true);
    }

    protected function tearDown(): void
    {
        try {
            (new Filesystem())->remove(Kernel::workDir());
        } finally {
            // Booting a kernel sets variables of the environment: they are
            // restored so the test does not leave them behind.
            $_ENV = $this->environment;
            $_SERVER = $this->server;
            putenv($this->shellVerbosity === false ? 'SHELL_VERBOSITY' : 'SHELL_VERBOSITY=' . $this->shellVerbosity);
        }
    }

    public function testTheBundleHasTheExpectedRootPathAndConfigurationAlias(): void
    {
        $bundle = new DerafuSudoBundle();
        self::assertSame(dirname(__DIR__, 2), $bundle->getPath());
        $extension = $bundle->getContainerExtension();
        self::assertNotNull($extension);
        self::assertSame('derafu_sudo', $extension->getAlias());
    }

    public function testTheDefaultConfiguration(): void
    {
        $kernel = new Kernel([]);
        try {
            $kernel->boot();
            $container = $kernel->getContainer();

            self::assertSame(900, $container->getParameter('derafu.sudo.ttl'));
            self::assertSame('@DerafuSudo/layout.html.twig', $container->getParameter('derafu.sudo.layout'));
            self::assertNull($container->getParameter('derafu.sudo.login_route'));
            self::assertSame('/', $container->getParameter('derafu.sudo.default_target'));
            self::assertSame([], $container->getParameter('derafu.sudo.passkey.allowed_origins'));
        } finally {
            $kernel->shutdown();
        }
    }

    public function testTheConfigurationOfTheApplicationReachesTheServices(): void
    {
        $kernel = new Kernel(['ttl' => 120, 'layout' => 'base.html.twig', 'login_route' => 'login', 'default_target' => '/home?welcome=1', 'attempts' => ['limit' => 2, 'interval' => 60], 'passkey' => ['allowed_origins' => ['https://app.example', 'http://localhost:8000']]]);
        try {
            $kernel->boot();
            $container = $kernel->getContainer();

            self::assertSame(120, $container->getParameter('derafu.sudo.ttl'));
            self::assertSame('base.html.twig', $container->getParameter('derafu.sudo.layout'));
            self::assertSame('login', $container->getParameter('derafu.sudo.login_route'));
            self::assertSame('/home?welcome=1', $container->getParameter('derafu.sudo.default_target'));
            self::assertSame(['https://app.example', 'http://localhost:8000'], $container->getParameter('derafu.sudo.passkey.allowed_origins'));

            // The limiter of the attempts has the limit of the application.
            $testContainer = $container->get('test.service_container');
            self::assertInstanceOf(\Symfony\Component\DependencyInjection\ContainerInterface::class, $testContainer);
            $limiter = $testContainer->get('limiter.derafu_sudo');
            self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
            $user = $limiter->create('someone');
            self::assertTrue($user->consume()->isAccepted());
            self::assertTrue($user->consume()->isAccepted());
            self::assertFalse($user->consume()->isAccepted());
        } finally {
            $kernel->shutdown();
        }
    }

    public function testTheOptionsCanComeFromEnvironmentVariables(): void
    {
        putenv('DERAFU_SUDO_TEST_TTL=120');
        putenv('DERAFU_SUDO_TEST_ALLOWED_ORIGINS=https://app.example,http://localhost:8000');
        $kernel = new Kernel(['ttl' => '%env(int:DERAFU_SUDO_TEST_TTL)%', 'passkey' => ['allowed_origins' => '%env(csv:DERAFU_SUDO_TEST_ALLOWED_ORIGINS)%']]);
        try {
            $kernel->boot();
            $container = $kernel->getContainer();

            self::assertSame(120, $container->getParameter('derafu.sudo.ttl'));
            self::assertSame(['https://app.example', 'http://localhost:8000'], $container->getParameter('derafu.sudo.passkey.allowed_origins'));
        } finally {
            $kernel->shutdown();
            putenv('DERAFU_SUDO_TEST_TTL');
            putenv('DERAFU_SUDO_TEST_ALLOWED_ORIGINS');
        }
    }

    public function testTheAttemptsAreCountedUnderALockAndTheApplicationCannotTurnItOff(): void
    {
        $kernel = new Kernel([], ['lock' => false]);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage('requires the Lock component to be configured');

        try {
            $kernel->boot();
        } finally {
            $kernel->shutdown();
        }
    }

    public function testTheAttemptsAreStoredInTheCacheOfTheRateLimiterByDefault(): void
    {
        $kernel = new Kernel([]);
        try {
            $kernel->boot();

            self::assertSame(FilesystemAdapter::class, $this->cachePoolOfTheLimiter($kernel)::class);
        } finally {
            $kernel->shutdown();
        }
    }

    public function testTheApplicationChoosesWhereTheAttemptsAreStored(): void
    {
        $kernel = new Kernel([], [
            'cache' => ['pools' => ['cache.shared' => ['adapter' => 'cache.adapter.array']]],
            'rate_limiter' => ['derafu_sudo' => ['cache_pool' => 'cache.shared']],
        ]);
        try {
            $kernel->boot();

            self::assertSame(ArrayAdapter::class, $this->cachePoolOfTheLimiter($kernel)::class);
        } finally {
            $kernel->shutdown();
        }
    }

    public function testEveryServiceThatImplementsAFactorIsOne(): void
    {
        $kernel = new Kernel([]);
        try {
            $kernel->boot();
            $testContainer = $kernel->getContainer()->get('test.service_container');
            self::assertInstanceOf(ContainerInterface::class, $testContainer);
            $controller = $testContainer->get(SudoController::class);
            self::assertInstanceOf(SudoController::class, $controller);

            $factors = (new ReflectionProperty($controller, 'factors'))->getValue($controller);
            self::assertIsIterable($factors);
            $classes = [];
            foreach ($factors as $factor) {
                self::assertIsObject($factor);
                $classes[] = $factor::class;
            }
            sort($classes);

            self::assertSame([TotpFactor::class, PinFactor::class], $classes);
        } finally {
            $kernel->shutdown();
        }
    }

    public function testThePasskeysAreAMethodBesidesTheOnesOfTheApplicationWhenItHasTheirBundle(): void
    {
        $this->assertSame([PasskeyMethod::class, CodeMethod::class], $this->methodsOf(new Kernel([])));
    }

    public function testThereAreNoPasskeysWithoutTheirBundleButTheMethodsOfTheApplicationAre(): void
    {
        $this->assertSame([CodeMethod::class], $this->methodsOf(new Kernel([], passkeys: false)));
    }

    /**
     * The classes of the methods that the controller offers.
     *
     * @return list<string>
     */
    private function methodsOf(Kernel $kernel): array
    {
        try {
            $kernel->boot();
            $testContainer = $kernel->getContainer()->get('test.service_container');
            self::assertInstanceOf(ContainerInterface::class, $testContainer);
            $controller = $testContainer->get(SudoController::class);
            self::assertInstanceOf(SudoController::class, $controller);

            $methods = (new ReflectionProperty($controller, 'methods'))->getValue($controller);
            self::assertIsIterable($methods);
            $classes = [];
            foreach ($methods as $method) {
                self::assertIsObject($method);
                $classes[] = $method::class;
            }
            sort($classes);

            return $classes;
        } finally {
            $kernel->shutdown();
        }
    }

    /**
     * The cache pool where the limiter of the attempts keeps its count.
     */
    private function cachePoolOfTheLimiter(Kernel $kernel): object
    {
        $testContainer = $kernel->getContainer()->get('test.service_container');
        self::assertInstanceOf(ContainerInterface::class, $testContainer);
        $limiter = $testContainer->get('limiter.derafu_sudo');
        self::assertInstanceOf(RateLimiterFactory::class, $limiter);

        $storage = (new ReflectionProperty($limiter, 'storage'))->getValue($limiter);
        self::assertInstanceOf(CacheStorage::class, $storage);

        $pool = (new ReflectionProperty($storage, 'pool'))->getValue($storage);
        self::assertIsObject($pool);

        return $pool;
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidConfiguration(): iterable
    {
        yield 'a ttl that is too short' => [['ttl' => 59]];
        yield 'a ttl that is not a number' => [['ttl' => 'long']];
        yield 'a limit of no attempts' => [['attempts' => ['limit' => 0]]];
        yield 'an interval of no time' => [['attempts' => ['interval' => 0]]];
        yield 'an empty layout' => [['layout' => '']];
        yield 'a default target that is not a path' => [['default_target' => 'dashboard']];
        yield 'a default target of another site' => [['default_target' => 'https://evil.example/']];
        yield 'a default target without scheme' => [['default_target' => '//evil.example']];
        yield 'a default target with a backslash' => [['default_target' => '/a\\b']];
        yield 'an empty default target' => [['default_target' => '']];
        yield 'a default target that is not text' => [['default_target' => 123]];
        yield 'allowed origins that are not a list' => [['passkey' => ['allowed_origins' => 'https://app.example']]];
        yield 'an empty allowed origin' => [['passkey' => ['allowed_origins' => ['']]]];
        yield 'an allowed origin that is not text' => [['passkey' => ['allowed_origins' => [['https://app.example']]]]];
        yield 'an unknown option' => [['unknown' => 'value']];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('invalidConfiguration')]
    public function testInvalidConfigurationPreventsApplicationBoot(array $config): void
    {
        $kernel = new Kernel($config);
        try {
            $this->expectException(InvalidConfigurationException::class);
            $kernel->boot();
        } finally {
            $kernel->shutdown();
        }
    }

    /**
     * @return iterable<string, array{array<string, mixed>, int, int}>
     */
    public static function attempts(): iterable
    {
        yield 'the default ones' => [[], 5, 900];
        yield 'the fewest that are accepted' => [['ttl' => 60, 'attempts' => ['limit' => 1, 'interval' => 1]], 1, 1];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[DataProvider('attempts')]
    public function testTheLimiterCountsTheAttemptsOfTheConfiguration(array $config, int $limit, int $interval): void
    {
        $kernel = new Kernel($config);
        try {
            $kernel->boot();
            $testContainer = $kernel->getContainer()->get('test.service_container');
            self::assertInstanceOf(ContainerInterface::class, $testContainer);
            $factory = $testContainer->get('limiter.derafu_sudo');
            self::assertInstanceOf(RateLimiterFactoryInterface::class, $factory);
            $limiter = $factory->create('someone');

            self::assertTrue($limiter->consume($limit)->isAccepted(), 'The attempts of the limit are accepted.');
            self::assertFalse($limiter->consume()->isAccepted(), 'One more is not.');
            self::assertSame($interval, (new ReflectionProperty($limiter, 'interval'))->getValue($limiter));
        } finally {
            $kernel->shutdown();
        }
    }

    public function testTheScriptsOfTheBundleArePublishedByAssetMapper(): void
    {
        $kernel = new Kernel([]);
        try {
            $kernel->boot();
            $testContainer = $kernel->getContainer()->get('test.service_container');
            self::assertInstanceOf(ContainerInterface::class, $testContainer);
            $assets = $testContainer->get(AssetMapperInterface::class);
            self::assertInstanceOf(AssetMapperInterface::class, $assets);

            foreach (['sudo-guard.js', 'sudo-methods.js'] as $file) {
                $asset = $assets->getAsset('@derafu/sudo/' . $file);
                self::assertNotNull($asset, $file);
                self::assertSame(realpath(dirname(__DIR__, 2) . '/assets/' . $file), realpath($asset->sourcePath));
            }
        } finally {
            $kernel->shutdown();
        }
    }
}
