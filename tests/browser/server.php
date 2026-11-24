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
 * the sessions of PHP, so a browser can log in, and the users that the tests use.
 */

use Derafu\TestsSudoBundle\Fixture\Kernel;
use Derafu\TestsSudoBundle\Fixture\User;
use Derafu\TestsSudoBundle\Fixture\UserProvider;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\Request;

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
    ['login_route' => 'login'],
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

$request = Request::createFromGlobals();
$response = $kernel->handle($request);
$response->send();
$kernel->terminate($request, $response);
