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

namespace Daycry\Auth\Services\Configuration;

use CodeIgniter\Config\Factories;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\Settings\Handlers\BaseHandler;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Models\ConfigurationRevisionStore;

/**
 * Read-only, opt-in Settings handler. A request loads one complete revision.
 */
final class ConfigurationSettingsHandler extends BaseHandler
{
    public const ALIAS = 'authConfiguration';

    private ?RequestInterface $request = null;

    /**
     * @var array<string, bool|int|string>
     */
    private array $values = [];

    public static function installed(): bool
    {
        $settings = config('Settings');
        $options  = get_object_vars($settings)[self::ALIAS] ?? [];

        return ($settings->handlers[0] ?? null) === self::ALIAS
            && ($options['class'] ?? null) === self::class
            && empty($options['writeable']);
    }

    public function has(string $class, string $property, ?string $context = null): bool
    {
        return $this->entry($class, $property, $context) !== null;
    }

    public function get(string $class, string $property, ?string $context = null): bool|int|string|null
    {
        $entry = $this->entry($class, $property, $context);
        if ($entry === null) {
            return null;
        }

        [$key, $value, $locked] = $entry;
        if (! $locked && $key === ConfigurationSecrets::LDAP_BIND_PASSWORD && is_string($value)) {
            return (new ConfigurationSecrets(config(AuthAdmin::class)))->resolve($key, $value);
        }

        return $value;
    }

    /**
     * @return array{string, bool|int|string, bool}|null
     */
    private function entry(string $class, string $property, ?string $context): ?array
    {
        $policy = config(AuthAdmin::class);
        if (! $policy->enabled || $context !== null) {
            return null;
        }

        $catalog = new ConfigurationCatalog($policy);
        $key     = $catalog->keyFor($class, $property);
        if ($key === null) {
            return null;
        }
        if (in_array($key, $policy->lockedSettings, true)) {
            $value = Factories::config($class)->{$property};

            return is_bool($value) || is_int($value) || is_string($value) ? [$key, $value, true] : null;
        }

        $request = service('request');
        if ($this->request !== $request) {
            $this->values  = ConfigurationRevisionStore::connect($policy)->active()['values'];
            $this->request = $request;
        }

        return isset($this->values[$key]) ? [$key, $this->values[$key], false] : null;
    }
}
