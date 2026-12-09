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

use Webauthn\Bundle\Repository\PublicKeyCredentialUserEntityRepositoryInterface;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The user entities of the passkeys of the application of the tests (the
 * `user_repository` of `web-auth/webauthn-symfony-bundle`), in memory: the name
 * of each one is the identifier of its user.
 */
final class PasskeyUserRepository implements PublicKeyCredentialUserEntityRepositoryInterface
{
    /**
     * @var array<string, PublicKeyCredentialUserEntity> By name.
     */
    private array $users = [];

    public function add(PublicKeyCredentialUserEntity $user): void
    {
        $this->users[$user->name] = $user;
    }

    /**
     * The user entity of the user is gone, as when the application deletes the
     * last passkey of a user.
     */
    public function remove(string $username): void
    {
        unset($this->users[$username]);
    }

    public function findOneByUsername(string $username): ?PublicKeyCredentialUserEntity
    {
        return $this->users[$username] ?? null;
    }

    public function findOneByUserHandle(string $userHandle): ?PublicKeyCredentialUserEntity
    {
        foreach ($this->users as $user) {
            if ($user->id === $userHandle) {
                return $user;
            }
        }

        return null;
    }
}
