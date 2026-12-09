<?php

declare(strict_types=1);

?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Authentication configuration</title>
    <style>
        body { margin: 0; background: #f0f3f6; color: #172635; font: 1rem/1.5 system-ui, sans-serif; }
        main { max-width: 76rem; margin: auto; padding: 2rem 1rem; }
        section { background: white; border: 1px solid #d5dee6; margin-bottom: 1.25rem; padding: 1.25rem; border-radius: .6rem; }
        h1, h2 { line-height: 1.2; }
        table { border-collapse: collapse; width: 100%; }
        td, th { text-align: left; vertical-align: top; border-bottom: 1px solid #e1e8ed; padding: .6rem; }
        input, select, button { font: inherit; }
        button { border: 1px solid #164c63; background: #164c63; color: white; padding: .5rem .85rem; border-radius: .35rem; cursor: pointer; }
        a { color: #135c80; }
        form { margin-top: .75rem; }
        .scroll { overflow-x: auto; }
        code { overflow-wrap: anywhere; }
        .muted { color: #516371; }
    </style>
</head>
<body>
<main>
    <h1>Authentication configuration</h1>
    <?php if ($screen === 'error'): ?>
        <section>
            <p><?= esc($message) ?></p>
        </section>
    <?php elseif ($screen === 'index'): ?>
        <?php if ($mayReadOidc || $organizationScopes !== []): ?>
            <section>
                <h2>Integrations</h2>
                <ul>
                    <?php if ($mayReadOidc): ?>
                        <li><a href="<?= esc(url_to('auth-config-oidc'), 'attr') ?>">OpenID Connect clients</a></li>
                    <?php endif ?>
                    <?php foreach ($organizationScopes as $uuid): ?>
                        <li><a href="<?= esc(url_to('auth-config-organization', $uuid), 'attr') ?>">Organization <?= esc($uuid) ?></a></li>
                    <?php endforeach ?>
                </ul>
            </section>
        <?php endif ?>
        <section>
            <h2>Effective settings</h2>
            <p>Active revision <?= esc((string) $active['generation']) ?></p>
            <?php if (! $mayEdit): ?>
                <p class="muted">Editing requires an authorized editor and the configuration Settings handler.</p>
            <?php endif ?>
            <?php if ($mayEdit): ?>
                <form method="post" action="<?= esc(url_to('auth-config-draft'), 'attr') ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="base" value="<?= esc((string) $active['generation'], 'attr') ?>">
            <?php endif ?>
            <div class="scroll">
                <table>
                    <thead>
                        <tr><th scope="col">Setting</th><th scope="col">Effective value</th><th scope="col">Origin</th><?php if ($mayEdit): ?><th scope="col">Change</th><?php endif ?></tr>
                    </thead>
                    <tbody>
                    <?php foreach ($settings as $key => $setting): ?>
                        <?php $label = 'setting-' . str_replace('.', '-', $key) ?>
                        <tr>
                            <th scope="row"><label for="<?= esc($label, 'attr') ?>"><code><?= esc($key) ?></code></label></th>
                            <td><?= esc($setting['value'] === null ? (in_array($setting['mode'], ['secret', 'reference'], true) ? 'Protected' : 'Managed by deployment') : json_encode($setting['value'], JSON_THROW_ON_ERROR)) ?></td>
                            <td><?= esc($setting['origin']) ?></td>
                            <?php if ($mayEdit): ?>
                                <td>
                                    <?php if ($setting['mode'] === 'runtime' && $setting['type'] === 'boolean'): ?>
                                        <select id="<?= esc($label, 'attr') ?>" name="values[<?= esc($key, 'attr') ?>]">
                                            <option value="">Keep current</option><option value="1">Enabled</option><option value="0">Disabled</option>
                                        </select>
                                    <?php elseif ($setting['mode'] === 'runtime'): ?>
                                        <input id="<?= esc($label, 'attr') ?>" name="values[<?= esc($key, 'attr') ?>]" type="number" min="<?= esc((string) $setting['min'], 'attr') ?>" max="<?= esc((string) $setting['max'], 'attr') ?>" placeholder="Keep current">
                                    <?php elseif ($setting['mode'] === 'reference'): ?>
                                        <select id="<?= esc($label, 'attr') ?>" name="values[<?= esc($key, 'attr') ?>]">
                                            <option value="">Keep current reference</option>
                                            <?php foreach ($setting['choices'] as $alias): ?>
                                                <option value="<?= esc($alias, 'attr') ?>"><?= esc($alias) ?></option>
                                            <?php endforeach ?>
                                        </select>
                                    <?php endif ?>
                                    <?php if (in_array($setting['mode'], ['runtime', 'reference'], true) && isset($active['values'][$key])): ?>
                                        <label><input type="checkbox" name="inherit[]" value="<?= esc($key, 'attr') ?>"> Use application value</label>
                                    <?php endif ?>
                                </td>
                            <?php endif ?>
                        </tr>
                    <?php endforeach ?>
                    </tbody>
                </table>
            </div>
            <?php if ($mayEdit): ?>
                    <p><button type="submit">Review changes</button></p>
                </form>
            <?php endif ?>
        </section>
        <section>
            <h2>Recent activity</h2>
            <ul>
            <?php foreach ($history as $event): ?>
                <li><?= esc($event['created_at']) ?> UTC · <?= esc($event['operation']) ?> · <?= esc($event['actor']) ?>
                    <a href="<?= esc(url_to('auth-config-review', $event['revision_id']), 'attr') ?>">View revision</a>
                </li>
            <?php endforeach ?>
            </ul>
        </section>
    <?php elseif ($screen === 'resources'): ?>
        <?php if ($mayReadConfiguration): ?><p><a href="<?= esc(url_to('auth-config-index'), 'attr') ?>">Effective settings</a></p><?php endif ?>
        <h2><?= esc($title) ?></h2>
        <?php foreach ($tables as [$heading, $columns, $rows]): ?>
            <section>
                <h3><?= esc($heading) ?></h3>
                <table>
                    <thead><tr><?php foreach ($columns as $column): ?><th scope="col"><?= esc($column) ?></th><?php endforeach ?></tr></thead>
                    <tbody>
                    <?php foreach ($rows as $row): ?>
                        <tr><?php foreach ($row as $value): ?><td><?= esc((string) $value) ?></td><?php endforeach ?></tr>
                    <?php endforeach ?>
                    </tbody>
                </table>
            </section>
        <?php endforeach ?>
        <?php if ($scim !== null): ?>
            <section>
                <h3>SCIM token administration</h3>
                <?php if ($scim['mayManage']): ?>
                    <?php foreach (['issue' => 'Issue token', 'rotate' => 'Rotate token', 'revoke' => 'Revoke token'] as $operation => $label): ?>
                        <?php if ($operation === 'issue' || $scim['targets'] !== []): ?>
                            <details>
                                <summary><?= esc($label) ?></summary>
                                <form method="post" action="<?= esc(url_to('auth-config-scim-draft', $scim['organization']), 'attr') ?>">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="operation" value="<?= esc($operation, 'attr') ?>">
                                    <?php if ($operation !== 'issue'): ?>
                                        <label>Token <select name="target" required>
                                            <option value="">Select a token</option>
                                            <?php foreach ($scim['targets'] as $target): ?>
                                                <option value="<?= esc($target->uuid, 'attr') ?>"><?= esc($target->name ?? 'Token') ?> (<?= esc($target->uuid) ?>)</option>
                                            <?php endforeach ?>
                                        </select></label>
                                    <?php endif ?>
                                    <?php if ($operation !== 'revoke'): ?>
                                        <label>Token name <input name="name" maxlength="255" required></label>
                                        <label>Expires after <input name="days" type="number" min="1" max="365" value="30" required> days</label>
                                    <?php endif ?>
                                    <button type="submit">Prepare request</button>
                                </form>
                            </details>
                        <?php endif ?>
                    <?php endforeach ?>
                <?php endif ?>
            </section>
        <?php endif ?>
        <?php if ($oidc !== null && $oidc['mayManage']): ?>
            <section>
                <h3>OpenID Connect client administration</h3>
                <?php foreach (['create' => 'Register client', 'rename' => 'Rename client', 'rotate' => 'Rotate client secret', 'revoke' => 'Revoke client'] as $operation => $label): ?>
                    <?php $targets = $operation === 'rotate' ? array_filter($oidc['targets'], static fn ($client) => ! $client->isPublic()) : $oidc['targets'] ?>
                    <?php if ($operation === 'create' || $targets !== []): ?>
                        <details>
                            <summary><?= esc($label) ?></summary>
                            <form method="post" action="<?= esc(url_to('auth-config-oidc-draft'), 'attr') ?>">
                                <?= csrf_field() ?>
                                <input type="hidden" name="operation" value="<?= esc($operation, 'attr') ?>">
                                <?php if ($operation !== 'create'): ?>
                                    <label>Client <select name="target" required>
                                        <option value="">Select a client</option>
                                        <?php foreach ($targets as $target): ?>
                                            <option value="<?= esc($target->client_id, 'attr') ?>"><?= esc($target->name) ?> (<?= esc($target->client_id) ?>)</option>
                                        <?php endforeach ?>
                                    </select></label>
                                <?php endif ?>
                                <?php if (in_array($operation, ['create', 'rename'], true)): ?>
                                    <label>Client name <input name="name" maxlength="255" required></label>
                                <?php endif ?>
                                <?php if ($operation === 'create'): ?>
                                    <p><label>Redirect URIs, one per line <textarea name="redirectUris" maxlength="15000" required></textarea></label></p>
                                    <p><label>Post-logout URIs, one per line <textarea name="postLogoutRedirectUris" maxlength="15000"></textarea></label></p>
                                    <label>Scopes <input name="scopes" value="openid" maxlength="1000"></label>
                                    <label>Authentication <select name="authMethod">
                                        <option value="client_secret_basic">Client secret (Basic)</option>
                                        <option value="client_secret_post">Client secret (POST)</option>
                                        <option value="none">Public client</option>
                                    </select></label>
                                <?php endif ?>
                                <button type="submit">Prepare request</button>
                            </form>
                        </details>
                    <?php endif ?>
                <?php endforeach ?>
            </section>
        <?php endif ?>
        <?php if ($sso !== null && $sso['mayManage'] && $sso['targets'] !== []): ?>
            <section>
                <h3>SSO connection administration</h3>
                <?php foreach (['rename' => 'Rename connection', 'enable' => 'Enable connection', 'disable' => 'Disable connection'] as $operation => $label): ?>
                    <?php $targets = array_filter($sso['targets'], static fn ($connection) => $operation === 'rename' || $connection->enabled === ($operation === 'disable')) ?>
                    <?php if ($targets !== []): ?>
                        <details>
                            <summary><?= esc($label) ?></summary>
                            <form method="post" action="<?= esc(url_to('auth-config-sso-draft', $sso['organization']), 'attr') ?>">
                                <?= csrf_field() ?>
                                <input type="hidden" name="operation" value="<?= esc($operation, 'attr') ?>">
                                <label>Connection <select name="target" required>
                                    <option value="">Select a connection</option>
                                    <?php foreach ($targets as $target): ?>
                                        <option value="<?= esc($target->uuid, 'attr') ?>"><?= esc($target->name) ?> (<?= esc($target->uuid) ?>)</option>
                                    <?php endforeach ?>
                                </select></label>
                                <?php if ($operation === 'rename'): ?>
                                    <label>Connection name <input name="name" maxlength="255" required></label>
                                <?php endif ?>
                                <button type="submit">Prepare request</button>
                            </form>
                        </details>
                    <?php endif ?>
                <?php endforeach ?>
            </section>
        <?php endif ?>
        <?php $requests = array_merge($scim['requests'] ?? [], $oidc['requests'] ?? [], $sso['requests'] ?? []) ?>
        <?php if ($requests !== []): ?>
            <section>
                <h3>Recent requests</h3>
                <ul>
                    <?php foreach ($requests as $request): ?>
                        <li><a href="<?= esc(url_to('auth-config-integration-review', $request['id']), 'attr') ?>"><?= esc(strtoupper($request['family']) . ' · ' . ucfirst($request['operation'])) ?></a>
                            · <?= esc($request['completedAt'] !== null ? 'Applied' : ($request['approvedAt'] !== null ? 'Reviewed' : 'Awaiting approval')) ?></li>
                    <?php endforeach ?>
                </ul>
            </section>
        <?php endif ?>
    <?php elseif ($screen === 'integration-review'): ?>
        <?php $isOidc = $change['family'] === 'oidc' ?>
        <?php $familyLabel = $isOidc ? 'OpenID Connect' : strtoupper($change['family']) ?>
        <?php $back = $isOidc ? url_to('auth-config-oidc') : url_to('auth-config-organization', $change['scope']) ?>
        <p><a href="<?= esc($back, 'attr') ?>">Integration inventory</a></p>
        <section>
            <h2>Review <?= esc($familyLabel) ?> request</h2>
            <dl>
                <dt>Operation</dt><dd><?= esc(ucfirst($change['operation'])) ?></dd>
                <?php if (! $isOidc): ?><dt>Organization</dt><dd><?= esc($change['scope']) ?></dd><?php endif ?>
                <?php if ($change['target'] !== null): ?><dt>Target</dt><dd><?= esc($change['target']) ?></dd><?php endif ?>
                <?php foreach (['name' => 'Name', 'days' => 'Lifetime in days', 'redirectUris' => 'Redirect URIs', 'postLogoutRedirectUris' => 'Post-logout URIs', 'scopes' => 'Scopes', 'authMethod' => 'Authentication', 'enabled' => 'Status'] as $key => $label): ?>
                    <?php if (isset($change['fields'][$key])): ?>
                        <?php $value = $change['fields'][$key]; $value = is_bool($value) ? ($value ? 'Enabled' : 'Disabled') : $value ?>
                        <dt><?= esc($label) ?></dt><dd><?= esc(is_array($value) ? implode(', ', $value) : (string) $value) ?></dd>
                    <?php endif ?>
                <?php endforeach ?>
                <dt>Author</dt><dd><?= esc($change['author']) ?></dd>
                <?php if ($change['approver'] !== null): ?><dt>Approved by</dt><dd><?= esc($change['approver']) ?></dd><?php endif ?>
                <?php if ($change['resultId'] !== null): ?><dt>Result</dt><dd><?= esc($change['resultId']) ?></dd><?php endif ?>
            </dl>
            <?php if ($change['operation'] === 'rotate'): ?><p>Applying this request invalidates the existing credential immediately.</p><?php endif ?>
            <?php if ($change['completedAt'] !== null): ?><p>Request applied.</p><?php endif ?>
            <?php foreach ($tokens as $operation => $token): ?>
                <form method="post" action="<?= esc(url_to('auth-config-integration-' . $operation, $change['id']), 'attr') ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="confirmation" value="<?= esc($token, 'attr') ?>">
                    <button type="submit"><?= esc(ucfirst($operation)) ?> request</button>
                </form>
            <?php endforeach ?>
        </section>
    <?php elseif ($screen === 'integration-result'): ?>
        <section>
            <h2>Request applied</h2>
            <p>Resource ID <code><?= esc($result['id']) ?></code></p>
            <?php if ($result['secret'] !== null): ?>
                <p>Copy this credential now. It is displayed once.</p>
                <code><?= esc($result['secret']) ?></code>
            <?php endif ?>
            <p><a href="<?= esc(url_to('auth-config-integration-review', $requestId), 'attr') ?>">View request</a></p>
        </section>
    <?php else: ?>
        <p><a href="<?= esc(url_to('auth-config-index'), 'attr') ?>">Effective settings</a></p>
        <section>
            <h2>Review revision</h2>
            <?php if ($critical): ?><p>These changes require approval from a second operator.</p><?php endif ?>
            <?php if ($needsNewApproval): ?><p>The previous approval is no longer valid. Prepare a new draft for review.</p><?php endif ?>
            <?php if (! $isPending): ?><p>This revision is no longer available for publication.</p><?php endif ?>
            <table>
                <thead><tr><th scope="col">Setting</th><th scope="col">Active override</th><th scope="col">Proposed override</th></tr></thead>
                <tbody>
                <?php foreach ($diff as $key => [$before, $after]): ?>
                    <tr>
                        <th scope="row"><code><?= esc($key) ?></code></th>
                        <td><?= esc($before === null ? 'Application value' : json_encode($before, JSON_THROW_ON_ERROR)) ?></td>
                        <td><?= esc($after === null ? 'Application value' : json_encode($after, JSON_THROW_ON_ERROR)) ?></td>
                    </tr>
                <?php endforeach ?>
                </tbody>
            </table>
            <?php foreach ($tokens as $operation => $token): ?>
                <form method="post" action="<?= esc(url_to('auth-config-' . $operation, $id), 'attr') ?>">
                    <?= csrf_field() ?>
                    <input type="hidden" name="confirmation" value="<?= esc($token, 'attr') ?>">
                    <button type="submit"><?= esc(ucfirst($operation)) ?> revision</button>
                </form>
            <?php endforeach ?>
            <?php if ($mayRestore): ?>
                <form method="post" action="<?= esc(url_to('auth-config-restore', $id), 'attr') ?>">
                    <?= csrf_field() ?>
                    <button type="submit">Prepare restoration</button>
                </form>
            <?php endif ?>
        </section>
    <?php endif ?>
</main>
</body>
</html>
