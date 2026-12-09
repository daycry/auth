<?php

declare(strict_types=1);

/**
 * This file is part of Daycry Auth.
 *
 * (c) Daycry <daycry9@proton.me>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Daycry\Auth\Commands;

use Daycry\Auth\Interfaces\LdapAuthenticatorInterface;
use Throwable;

/**
 * Diagnoses the LDAP configuration without ever handling a user password.
 */
class LdapCommand extends BaseCommand
{
    /**
     * @var string
     */
    protected $name = 'auth:ldap';

    /**
     * @var string
     */
    protected $description = 'Diagnose LDAP sign-in: connect, bind the service account and look a login up.';

    /**
     * @var string
     */
    protected $usage = 'auth:ldap test <login>';

    /**
     * @var array<string, string>
     */
    protected $arguments = [
        'action' => 'Only `test` is supported.',
        'login'  => 'E-mail or username to look up.',
    ];

    /**
     * @param array<int|string, string|null> $params
     */
    public function run(array $params): int
    {
        $action = (string) ($params[0] ?? '');
        $login  = trim((string) ($params[1] ?? ''));

        if ($action !== 'test' || $login === '') {
            $this->error('Usage: php spark ' . $this->usage);

            return EXIT_ERROR;
        }

        /** @var LdapAuthenticatorInterface $ldap */
        $ldap = service('ldapAuthenticator');

        if (! $ldap->isEnabled()) {
            $this->error('LDAP sign-in is disabled (AuthLdap::$enabled = false).');

            return EXIT_ERROR;
        }

        try {
            $result = $ldap->lookup($login);
        } catch (Throwable $e) {
            $this->error('LDAP check failed: ' . $e->getMessage());

            return EXIT_ERROR;
        }

        $this->write('Connection and service-account bind: OK', 'green');
        $this->write('Entries found: ' . $result['count']);

        if ($result['count'] !== 1) {
            $this->error($result['count'] === 0 ? 'No entry matches the filter.' : 'More than one entry matches: sign-in is refused.');

            return EXIT_ERROR;
        }

        $this->write('DN: ' . ($result['dn'] ?? ''));

        foreach ($result['attributes'] ?? [] as $field => $value) {
            $this->write(sprintf('  %-12s %s', $field, $value ?? '(missing)'));
        }

        $groups = $result['groups'] ?? [];
        $this->write('Mapped local groups: ' . ($groups === [] ? '(none)' : implode(', ', $groups)));

        return EXIT_SUCCESS;
    }
}
