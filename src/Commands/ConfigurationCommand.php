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

use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Models\ConfigurationRevisionStore;
use Daycry\Auth\Services\Configuration\ConfigurationAccess;
use Daycry\Auth\Services\Configuration\ConfigurationCatalog;
use Daycry\Auth\Services\Configuration\ConfigurationManager;
use Throwable;

class ConfigurationCommand extends BaseCommand
{
    protected $name        = 'auth:configuration';
    protected $description = 'Inspect the active configuration revision or restore it from an authorized console.';
    protected $usage       = 'auth:configuration active | restore <revision-id|defaults>';

    public function run(array $params): int
    {
        if (! is_cli()) {
            return 1;
        }

        try {
            $policy = config(AuthAdmin::class);
            $store  = ConfigurationRevisionStore::connect($policy);
            $active = $store->active();
            $action = $params[0] ?? '';

            if ($action === 'active' && count($params) === 1) {
                $this->write('Generation ' . $active['generation'] . ', revision ' . ($active['id'] ?? 'defaults'));

                return 0;
            }
            if ($action !== 'restore' || count($params) !== 2) {
                $this->error($this->usage);

                return 1;
            }

            $values = [];
            if ($params[1] !== 'defaults') {
                $revision = $store->revision($params[1]);
                if ($revision['generation'] === null) {
                    throw new ConfigurationException('Only a published revision can be restored.', 422);
                }
                $values = $revision['values'];
            }

            $manager = new ConfigurationManager(new ConfigurationCatalog($policy), new ConfigurationAccess($policy), $store);
            $manager->validateValues($values);
            $id = $store->restore('console', $active['generation'], $values);
            $this->write('Restored configuration as revision ' . $id);

            return 0;
        } catch (ConfigurationException $e) {
            $this->error($e->getMessage());

            return 1;
        } catch (Throwable $e) {
            log_message('error', 'Configuration console recovery failed ({type}).', ['type' => $e::class]);
            $this->error('Configuration storage is unavailable.');

            return 1;
        }
    }
}
