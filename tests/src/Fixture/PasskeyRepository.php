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

use Webauthn\Bundle\Repository\CanSaveCredentialRecord;
use Webauthn\Bundle\Repository\CredentialRecordRepositoryInterface;
use Webauthn\CredentialRecord;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * The passkeys of the application of the tests (the `credential_repository` of
 * `web-auth/webauthn-symfony-bundle`), in memory: the tests add them.
 *
 * As a database, it keeps copies: what is changed in a passkey that it gave is
 * not kept until it is saved.
 */
final class PasskeyRepository implements CredentialRecordRepositoryInterface, CanSaveCredentialRecord
{
    /**
     * @var array<string, CredentialRecord> By the id of the passkey.
     */
    private array $records = [];

    public function saveCredentialRecord(CredentialRecord $credentialRecord): void
    {
        $this->records[$credentialRecord->publicKeyCredentialId] = clone $credentialRecord;
    }

    public function findOneByCredentialId(string $publicKeyCredentialId): ?CredentialRecord
    {
        $record = $this->records[$publicKeyCredentialId] ?? null;

        return $record === null ? null : clone $record;
    }

    public function findAllForUserEntity(PublicKeyCredentialUserEntity $publicKeyCredentialUserEntity): array
    {
        $records = [];
        foreach ($this->records as $record) {
            if ($record->userHandle === $publicKeyCredentialUserEntity->id) {
                $records[] = clone $record;
            }
        }

        return $records;
    }
}
