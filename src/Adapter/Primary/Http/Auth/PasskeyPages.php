<?php

/**
 * This file is part of Clavia, an open-source OAuth 2.1 / OpenID Connect authorization server.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Adapter\Primary\Http\Auth;

use Clavia\Adapter\Primary\Http\Shared\HtmlPage;
use Clavia\Adapter\Primary\Http\Shared\Message;
use Clavia\Application\Authentication\Mfa\EnrolmentOnTheWay;
use Clavia\Application\Authentication\Passkey\AccountPasskeys;
use Clavia\Application\Authentication\Passkey\AssertionOptions;
use Clavia\Application\Authentication\Passkey\DescribedPasskey;
use Clavia\Application\Authentication\Passkey\RegistrationOptions;
use Clavia\Domain\Authentication\Passkey\CoseAlgorithm;
use Clavia\Domain\Authentication\Passkey\Passkey;
use Clavia\Domain\Authentication\Passkey\Transport;
use Clavia\Domain\Authentication\PasskeySetup;
use Clavia\Domain\Shared\Base64Url;
use Fig\Http\Message\StatusCodeInterface;

/**
 * The view models of the passkey pages: the account's passkeys, and the page that makes one.
 *
 * The page that makes one is the only page of this origin that runs script, `passkeys.js`, and
 * the options it hands the browser travel as JSON in an escaped `data-` attribute of its form —
 * data the page carries, never script it runs.
 */
final class PasskeyPages
{
    public const string PATH = '/auth/passkeys';

    /** Where a request asking for a passkey sends somebody who holds none. */
    public const string SETUP_PATH = self::PATH . '/setup';

    public const string SCRIPT = '/auth/static/passkeys.js';

    public const string START_AGAIN = 'passkeys.error.start_again';

    public const string ALREADY_REGISTERED = 'passkeys.error.already_registered';

    public const string INVALID_NAME = 'passkeys.error.invalid_name';

    public const string NOT_FOUND = 'passkeys.error.not_found';

    public const string LAST_WAY_IN = 'passkeys.error.last_way_in';

    public const string PASSWORD_KEPT = 'passkeys.password.kept';

    /** Where the account's password is removed (docs/design/passkey-policies.md §5.5). */
    public const string REMOVE_PASSWORD_PATH = '/auth/password/remove';

    private function __construct()
    {
    }

    /** The account's passkeys, and the way to add, rename or remove one. */
    public static function list(
        AccountPasskeys $passkeys,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::passkeys',
            title: Message::of('passkeys.title'),
            heading: Message::of('passkeys.heading'),
            returnTo: self::PATH,
            variables: [
                'email' => $passkeys->email,
                'passkeys' => array_map(self::row(...), $passkeys->passkeys),
                'canAddAnother' => $passkeys->canAddAnother(),
                'limit' => $passkeys->limit,
                'mayRemovePassword' => $passkeys->mayRemovePassword,
            ],
            error: $error,
            status: $status,
            // A row holds a passkey's name and facts, Rename and Remove.
            wide: true,
        );
    }

    /**
     * The address of the page where a held request waits for a passkey to be made: the handle travels,
     * never the request.
     *
     * @param non-empty-string $loginState
     */
    public static function setupAddress(#[\SensitiveParameter] string $loginState): string
    {
        return self::SETUP_PATH . '?' . http_build_query(['state' => $loginState], '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * What somebody asked for a passkey reads before making one (docs/design/passkey-policies.md §5.2):
     * who asks ("Acme Reports needs a passkey"), why, and one button. There is no way round it: the request
     * cannot go on without one. Or a passkey offered (§5.4): "Not now", and when it will be offered again.
     *
     * @param positive-int $offerIntervalDays `CLAVIA_PASSKEY_OFFER_INTERVAL_DAYS`: an offer is not made again
     *                                        before then, whatever the answer.
     */
    public static function setup(EnrolmentOnTheWay $onTheWay, int $offerIntervalDays): HtmlPage
    {
        // An offer (§5.4) may be declined, and its button shows only where a passkey can be made: the
        // module reveals it. A requirement has no way round it, and needs no script to say so.
        $offered = $onTheWay->passkeySetup === PasskeySetup::Offered;

        return new HtmlPage(
            template: 'auth::passkey-setup',
            title: Message::of($offered ? 'passkeys.offer.title' : 'passkeys.setup.title'),
            heading: match (true) {
                $offered => Message::of('passkeys.offer.title'),
                $onTheWay->application === null => Message::of('passkeys.setup.title'),
                default => Message::of('passkeys.setup.heading', ['application' => $onTheWay->application]),
            },
            returnTo: self::setupAddress($onTheWay->loginState),
            variables: [
                'application' => $onTheWay->application,
                'loginState' => $onTheWay->loginState,
                'offered' => $offered,
                'offerIntervalDays' => $offerIntervalDays,
            ],
            formOrigins: $onTheWay->formOrigins,
            script: $offered ? self::SCRIPT : null,
            // "Acme Reports needs a passkey", named from the look the page wears, as the login page is.
            brandedHeading: $offered ? null : Message::of('passkeys.setup.heading'),
        );
    }

    /** The page where the browser makes the passkey, from the options of an open ceremony. */
    public static function create(
        RegistrationOptions $options,
        ?Message $error = null,
        int $status = StatusCodeInterface::STATUS_OK,
        ?EnrolmentOnTheWay $onTheWay = null,
    ): HtmlPage {
        return new HtmlPage(
            template: 'auth::passkey-new',
            title: Message::of('passkeys.add.title'),
            heading: Message::of('passkeys.add.title'),
            variables: [
                'email' => $options->userName,
                'options' => json_encode(self::creationOptions($options), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
                // On the way to an application requiring a second factor: carried back to it.
                'loginState' => $onTheWay->loginState ?? '',
            ],
            // Making the passkey may lead straight back to the application's redirect URI.
            formOrigins: $onTheWay === null ? [] : $onTheWay->formOrigins,
            error: $error,
            status: $status,
            script: self::SCRIPT,
        );
    }

    /**
     * The recovery codes that came with the account's first passkey, shown this once — and, on
     * the way to an application, the way back to it.
     *
     * @param list<string> $codes
     */
    public static function recoveryCodes(array $codes, ?EnrolmentOnTheWay $onTheWay = null): HtmlPage
    {
        return new HtmlPage(
            template: 'auth::passkey-codes',
            title: Message::of('mfa.codes.title'),
            // The same page as two-factor's, saying the passkey is ready beneath the heading.
            heading: Message::of('mfa.codes.heading'),
            variables: [
                'codes' => $codes,
                'loginState' => $onTheWay->loginState ?? '',
                'application' => $onTheWay?->application,
            ],
            wide: true,
            formOrigins: $onTheWay === null ? [] : $onTheWay->formOrigins,
            script: MfaPages::CODES_SCRIPT,
        );
    }

    /**
     * `PublicKeyCredentialCreationOptionsJSON` (WebAuthn Level 3 §5.4, §5.1.9): every binary value
     * in base64url, which `PublicKeyCredential.parseCreationOptionsFromJSON()` reads as it is.
     *
     * @return array<string, mixed>
     */
    public static function creationOptions(RegistrationOptions $options): array
    {
        $user = $options->challenge->userId;
        assert($user !== null);

        return [
            'rp' => ['id' => $options->relyingParty->id, 'name' => $options->relyingParty->name],
            'user' => [
                'id' => Base64Url::encode($user->toBytes()),
                'name' => $options->userName,
                'displayName' => $options->displayName,
            ],
            'challenge' => $options->challenge->toBase64Url(),
            'pubKeyCredParams' => array_map(
                static fn (CoseAlgorithm $algorithm): array => ['type' => 'public-key', 'alg' => $algorithm->value],
                $options->algorithms(),
            ),
            'timeout' => $options->timeoutSeconds * 1000,
            'excludeCredentials' => array_map(
                static fn (Passkey $passkey): array => [
                    'type' => 'public-key',
                    'id' => $passkey->credentialId->toBase64Url(),
                    'transports' => array_map(static fn (Transport $t): string => $t->value, $passkey->transports),
                ],
                $options->exclude,
            ),
            'authenticatorSelection' => [
                'residentKey' => 'required',
                'requireResidentKey' => true,
                'userVerification' => 'required',
            ],
            'attestation' => 'none',
            'hints' => ['client-device', 'hybrid'],
        ];
    }

    /**
     * `PublicKeyCredentialRequestOptionsJSON` (WebAuthn Level 3 §5.5, §5.1.9), which
     * `PublicKeyCredential.parseRequestOptionsFromJSON()` reads as it is.
     *
     * @return array<string, mixed>
     */
    public static function requestOptions(AssertionOptions $options): array
    {
        return [
            'challenge' => $options->challenge->toBase64Url(),
            'rpId' => $options->relyingParty->id,
            'timeout' => $options->timeoutSeconds * 1000,
            'allowCredentials' => array_map(
                static fn (Passkey $passkey): array => [
                    'type' => 'public-key',
                    'id' => $passkey->credentialId->toBase64Url(),
                    'transports' => array_map(static fn (Transport $t): string => $t->value, $passkey->transports),
                ],
                $options->allow,
            ),
            'userVerification' => $options->requiresUserVerification() ? 'required' : 'preferred',
            'hints' => ['client-device', 'security-key', 'hybrid'],
        ];
    }

    /**
     * @return array{id: string, name: string, synced: bool, createdAt: int, lastUsedAt: int|null}
     */
    private static function row(DescribedPasskey $passkey): array
    {
        return [
            'id' => $passkey->id,
            'name' => $passkey->name,
            'synced' => $passkey->synced,
            // Timestamps: the page's language words them ({added, date, medium}).
            'createdAt' => $passkey->createdAt->getTimestamp(),
            'lastUsedAt' => $passkey->lastUsedAt?->getTimestamp(),
        ];
    }
}
