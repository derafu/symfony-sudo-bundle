<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

namespace Derafu\SudoBundle;

use Derafu\SudoBundle\Contract\SudoFactorInterface;
use Derafu\SudoBundle\Contract\SudoMethodInterface;
use Derafu\SudoBundle\Service\SudoTarget;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Totp\TotpAuthenticatorInterface;
use Symfony\Component\Config\Definition\Configuration;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Webauthn\Bundle\WebauthnBundle;

/**
 * Sudo mode: a time-limited state that means that the user proved their identity
 * recently, which the actions marked with `#[RequiresSudo]` ask for.
 */
final class DerafuSudoBundle extends AbstractBundle
{
    protected string $extensionAlias = 'derafu_sudo';

    /**
     * Defines the configuration accepted under `derafu_sudo`.
     */
    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                // Seconds without an action that requires sudo mode before it
                // expires: each action that requires it starts the window again.
                ->integerNode('ttl')
                    ->defaultValue(900)
                    ->min(60)
                ->end()
                // Attempts to confirm sudo mode (with the password or with a method)
                // that each user can make in an interval (seconds). Beyond that the
                // session is closed.
                ->arrayNode('attempts')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->integerNode('limit')->defaultValue(5)->min(1)->end()
                        ->integerNode('interval')->defaultValue(900)->min(1)->end()
                    ->end()
                ->end()
                // The Twig template that the confirmation page extends, with a
                // `content` block and a `title` block.
                ->stringNode('layout')
                    ->defaultValue('@DerafuSudo/layout.html.twig')
                    ->cannotBeEmpty()
                ->end()
                // The route that the user is sent to when the session is closed
                // for too many attempts. Without one, they are sent to `/`.
                ->scalarNode('login_route')
                    ->defaultNull()
                ->end()
                // Where the user goes after confirming sudo mode when there is no
                // better place: the request that asked for sudo mode was not a GET, and
                // neither a route nor the page that it was sent from can be used.
                ->stringNode('default_target')
                    ->defaultValue('/')
                    ->cannotBeEmpty()
                    ->validate()
                        ->ifTrue(static fn (string $target): bool => SudoTarget::local($target) === null)
                        ->thenInvalid('The default target must be a path of the application: it starts with a single "/" and has no backslash or control character, got "%s".')
                    ->end()
                ->end()
                // The passkeys (with `web-auth/webauthn-symfony-bundle`).
                ->arrayNode('passkey')
                    ->addDefaultsIfNotSet()
                    ->children()
                        // The origins that the answers of the passkeys come from, as
                        // `web-auth/webauthn-symfony-bundle` reads them
                        // (`scheme://host[:port]`). Without them, only the page over
                        // HTTPS, in its domain. A site served over HTTP (as
                        // `http://localhost` in development) lists its origin. The
                        // list can come from an environment variable
                        // (`%env(csv:WEBAUTHN_ALLOWED_ORIGINS)%`), which an array node
                        // of Symfony does not take.
                        ->variableNode('allowed_origins')
                            ->defaultValue([])
                            ->validate()
                                ->ifTrue(static fn (mixed $origins): bool => !is_array($origins) || !array_is_list($origins) || array_filter($origins, static fn (mixed $origin): bool => !is_string($origin) || $origin === '') !== [])
                                ->thenInvalid('The allowed origins of the passkeys must be a list of origins (texts that are not empty), got %s.')
                            ->end()
                        ->end()
                    ->end()
                ->end()
            ->end()
        ;
    }

    /**
     * Creates the limiter of Symfony that counts the attempts: the service
     * `limiter.derafu_sudo` is what the code uses.
     */
    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        // The attempts of the configuration of the bundle, as its extension
        // processes them. Only the attempts: the other options can come from
        // environment variables, which are not resolved yet.
        $attempts = array_map(
            static fn (mixed $config): array => is_array($config) ? array_intersect_key($config, ['attempts' => true]) : [],
            $builder->getExtensionConfig($this->extensionAlias),
        );
        /** @var array{attempts: array{limit: int, interval: int}} $config */
        $config = (new Processor())->processConfiguration(
            new Configuration($this, $builder, $this->extensionAlias),
            $attempts,
        );

        // The script of the guard (`sudo_guard()`) is served by AssetMapper.
        $container->extension('framework', [
            'asset_mapper' => ['paths' => [$this->getPath() . '/assets' => '@derafu/sudo']],
        ]);

        $container->extension('framework', [
            'rate_limiter' => [
                'derafu_sudo' => [
                    'policy' => 'sliding_window',
                    // Without a lock the attempts that arrive together are not
                    // counted one by one: it is required.
                    'lock_factory' => 'lock.factory',
                    'limit' => $config['attempts']['limit'],
                    'interval' => $config['attempts']['interval'] . ' seconds',
                ],
            ],
        ]);
    }

    /**
     * Loads the services of the bundle with the validated configuration.
     *
     * The factor that asks for the code of the authenticator app is only loaded
     * when the application has the packages of scheb for it, and the method of
     * the passkeys only when it has the bundle of `web-auth/webauthn-symfony-bundle`
     * (its repositories are what the method uses).
     *
     * @param array{ttl: int, layout: string, login_route: string|null, default_target: non-empty-string, passkey: array{allowed_origins: list<non-empty-string>}} $config
     */
    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        // Every service that implements SudoFactorInterface is a factor.
        $container->registerForAutoconfiguration(SudoFactorInterface::class)->addTag('derafu_sudo.factor');
        // And every service that implements SudoMethodInterface is a method.
        $container->registerForAutoconfiguration(SudoMethodInterface::class)->addTag('derafu_sudo.method');

        $configurator->import('../resources/config/symfony-sudo-bundle-services.yaml');
        if (interface_exists(TotpAuthenticatorInterface::class)) {
            $configurator->import('../resources/config/symfony-sudo-bundle-two-factor-services.yaml');
        }
        $bundles = $container->getParameter('kernel.bundles');
        if (is_array($bundles) && in_array(WebauthnBundle::class, $bundles, true)) {
            $configurator->import('../resources/config/symfony-sudo-bundle-passkey-services.yaml');
        }

        $parameters = $configurator->parameters();
        $parameters->set('derafu.sudo.ttl', $config['ttl']);
        $parameters->set('derafu.sudo.layout', $config['layout']);
        $parameters->set('derafu.sudo.login_route', $config['login_route']);
        $parameters->set('derafu.sudo.default_target', $config['default_target']);
        $parameters->set('derafu.sudo.passkey.allowed_origins', $config['passkey']['allowed_origins']);
    }
}
