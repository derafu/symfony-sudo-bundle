<?php

declare(strict_types=1);

/**
 * Derafu: Symfony Sudo Bundle - Sudo mode (re-authentication for sensitive actions) for Symfony applications.
 *
 * Copyright (c) 2026 Esteban De La Fuente Rubio / Derafu <https://www.derafu.dev>
 * Licensed under the MIT License.
 * See LICENSE file for more details.
 */

/**
 * The application of the browser tests, for `php -S`: the kernel of the tests with
 * the sessions of PHP, so a browser can log in, and the users that the tests use
 * (the ones named `passkey...` have a passkey, the one of `passkey.pem`, which the
 * virtual authenticator of the browser has too).
 */

use Derafu\TestsSudoBundle\Fixture\Kernel;
use Derafu\TestsSudoBundle\Fixture\Passkey;
use Derafu\TestsSudoBundle\Fixture\PasskeyRepository;
use Derafu\TestsSudoBundle\Fixture\PasskeyUserRepository;
use Derafu\TestsSudoBundle\Fixture\User;
use Derafu\TestsSudoBundle\Fixture\UserProvider;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\Request;
use Webauthn\PublicKeyCredentialUserEntity;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = is_string($uri) ? parse_url($uri, PHP_URL_PATH) : '/';

if ($path === '/ping') {
    echo 'pong';

    return true;
}

if ($path === '/turbo.js') {
    header('Content-Type: text/javascript');
    readfile(dirname(__DIR__, 2) . '/node_modules/@hotwired/turbo/dist/turbo.es2017-esm.js');

    return true;
}

if ($path === '/bootstrap.css') {
    header('Content-Type: text/css');
    readfile(dirname(__DIR__, 2) . '/node_modules/bootstrap/dist/css/bootstrap.min.css');

    return true;
}

if (!is_dir(Kernel::workDir())) {
    mkdir(Kernel::workDir(), 0777, true);
}

$kernel = new Kernel(
    // The passkeys answer from the page of the server, over HTTP.
    ['login_route' => 'login', 'passkey' => ['allowed_origins' => ['http://localhost:8765']]],
    ['session' => ['storage_factory_id' => 'session.storage.factory.native'], 'http_method_override' => true],
    debug: true,
    mountPath: (string) getenv('SUDO_MOUNT_PATH')
);
$kernel->boot();

// The password of every user is "correct horse". The hash is the same in every
// request: the firewall closes the session of a user whose hash changed.
$hash = '$2y$04$fLasLPPIQBmm7rdUx..DAeIYCQ.ZHDPXIpRY.OpFnyvXvPUBjfz36';
$container = $kernel->getContainer()->get('test.service_container');
$users = $container instanceof ContainerInterface ? $container->get(UserProvider::class) : null;
if (!$users instanceof UserProvider) {
    throw new RuntimeException('The users of the tests are not there.');
}

for ($number = 1; $number <= 80; $number++) {
    $users->add(new User('user' . $number, $hash));
}
$users->add(new User('pin1', $hash));

// The passkey of each user `passkeyN`: its id is `passkey-N` and its user handle
// `handle-passkeyN`, as the browser tests give them to the virtual authenticator.
$passkeys = $container->get(PasskeyRepository::class);
$passkeyUsers = $container->get(PasskeyUserRepository::class);
if (!$passkeys instanceof PasskeyRepository || !$passkeyUsers instanceof PasskeyUserRepository) {
    throw new RuntimeException('The passkeys of the tests are not there.');
}
$pem = (string) file_get_contents(dirname(__DIR__) . '/fixtures/passkey.pem');
for ($number = 1; $number <= 10; $number++) {
    $users->add(new User('passkey' . $number, $hash));
    $passkeyUsers->add(PublicKeyCredentialUserEntity::create('passkey' . $number, 'handle-passkey' . $number, 'passkey' . $number));
    $passkeys->saveCredentialRecord(Passkey::fromPem($pem, 'passkey-' . $number, 'handle-passkey' . $number)->record());
}

$request = Request::createFromGlobals();
$response = $kernel->handle($request);
$response->send();
$kernel->terminate($request, $response);
