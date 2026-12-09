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

namespace Daycry\Auth;

use BadMethodCallException;
use CodeIgniter\Router\RouteCollection;
use Daycry\Auth\Authentication\Authentication;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Authentication\Services\ImpersonationPolicy;
use Daycry\Auth\Config\Auth as AuthConfig;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Controllers\Admin\ConfigurationController;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Exceptions\AuthenticationException;
use Daycry\Auth\Interfaces\ActionInterface;
use Daycry\Auth\Interfaces\AuthenticatorInterface;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Libraries\Captcha\CaptchaSettings;
use Daycry\Auth\Libraries\Consent\ConsentDocuments;
use InvalidArgumentException;

/**
 * Facade for Authentication
 *
 * Common methods (defined by AuthenticatorInterface — available on every
 * authenticator: Session, AccessToken, JWT):
 *
 * @method Result               attempt(array $credentials = [])
 * @method Result               check(array $credentials)
 * @method bool                 checkAction(UserIdentity $identity, string $token)
 * @method void                 completeLogin(User $user)
 * @method void                 forget(?User $user = null)
 * @method ActionInterface|null getAction()
 * @method mixed                getLogCredentials(array $credentials)
 * @method string               getPendingMessage()
 * @method User|null            getPendingUser()
 * @method User|null            getUser()
 * @method bool                 hasAction(int|string|null $userId = null)
 * @method bool                 isAnonymous()
 * @method bool                 isPending()
 * @method bool                 loggedIn()
 * @method void                 login(User $user, bool $actions = true)
 * @method void                 loginById(int|string $userId)
 * @method void                 logout()
 * @method void                 recordActiveDate()
 *
 * Session-only methods (calling these through a stateless authenticator throws):
 * @method self remember(bool $shouldRemember = true)
 * @method void startLogin(User $user)
 * @method bool startUpAction(string $type, User $user)
 */
class Auth
{
    /**
     * The current version of CodeIgniter Shield
     */
    public const SHIELD_VERSION = '5.0.0';

    protected ?UserProviderInterface $userProvider = null;
    protected ?Authentication $authenticate        = null;

    /**
     * The Authenticator alias to use for this request.
     */
    protected ?string $alias = null;

    public function __construct(protected AuthConfig $config)
    {
    }

    protected function ensureAuthentication(): void
    {
        if ($this->authenticate !== null) {
            return;
        }

        $authenticate = new Authentication($this->config);
        $authenticate->setProvider($this->getProvider());

        $this->authenticate = $authenticate;
    }

    /**
     * Sets the Authenticator alias that should be used for this request.
     */
    public function setAuthenticator(?string $alias = null): self
    {
        if ($alias !== null) {
            $this->alias = $alias;
        }

        return $this;
    }

    /**
     * Returns the current authentication class.
     */
    public function getAuthenticator(): AuthenticatorInterface
    {
        $this->ensureAuthentication();

        return $this->authenticate
            ->factory($this->alias);
    }

    /**
     * Returns the current user, if logged in.
     */
    public function user(): ?User
    {
        return $this->getAuthenticator()->loggedIn()
            ? $this->getAuthenticator()->getUser()
            : null;
    }

    /**
     * Returns the current user's id, if logged in.
     *
     * @return int|string|null
     */
    public function id()
    {
        $user = $this->user();

        return $user?->id;
    }

    public function authenticate(array $credentials): Result
    {
        $this->ensureAuthentication();

        return $this->authenticate
            ->factory($this->alias)
            ->attempt($credentials);
    }

    /**
     * Will set the routes in your application to use
     * the Shield auth routes.
     *
     * Usage (in Config/Routes.php):
     *      - auth()->routes($routes);
     *      - auth()->routes($routes, ['except' => ['login', 'register']])
     */
    public function routes(RouteCollection &$routes, array $config = []): void
    {
        $authRoutes = config('Auth')->routes;

        $namespace = $config['namespace'] ?? 'Daycry\Auth\Controllers';

        // Defense in depth: skip the WebAuthn route group entirely when the
        // feature is globally disabled (the controller also 404s per-method).
        $disabledGroups = [];
        if (! (bool) (setting('AuthSecurity.webauthnEnabled') ?? false)) {
            $disabledGroups[] = 'webauthn';
        }
        if (! (bool) (setting('AuthSecurity.smsTwoFactorEnabled') ?? false)) {
            $disabledGroups[] = 'sms';
        }

        // Same for consent (no documents configured) and impersonation (off).
        if (! ConsentDocuments::enabled()) {
            $disabledGroups[] = 'consent';
        }
        if (! ImpersonationPolicy::config()['enabled']) {
            $disabledGroups[] = 'impersonation';
        }

        // Integrations: token introspection and OIDC back-channel logout.
        if (! (bool) ((setting('AuthSecurity.introspection') ?? [])['enabled'] ?? false)) {
            $disabledGroups[] = 'introspection';
        }
        $backchannel = array_filter(
            (array) config('AuthOAuth')->providers,
            static fn (array $provider): bool => ! empty($provider['backchannelLogout']),
        );
        if ($backchannel === []) {
            $disabledGroups[] = 'oauth-backchannel';
        }

        // Organizations, enterprise SSO and SCIM: each group exists only when enabled.
        $organizations = (bool) (setting('AuthOrganizations.enabled') ?? false);
        if (! $organizations) {
            $disabledGroups[] = 'organizations';
        }
        if (! $organizations || ! (bool) (setting('AuthOrganizations.ssoEnabled') ?? false)) {
            $disabledGroups[] = 'sso';
        }
        if (! $organizations || ! (bool) (setting('AuthOrganizations.scimEnabled') ?? false)) {
            $disabledGroups[] = 'scim';
        }

        // Same for the OpenID Connect provider (AuthIdentityProvider).
        if (! (bool) (setting('AuthIdentityProvider.enabled') ?? false)) {
            $disabledGroups[] = 'oidc';
        }

        $routeFilters = config('Auth')->routeFilters;
        if (array_key_exists('routeFilters', $config)) {
            $routeFilters = is_array($config['routeFilters']) ? array_replace($routeFilters, $config['routeFilters']) : false;
        }

        // Group => POST path of each form that must carry a CAPTCHA token
        // (empty while the CAPTCHA feature is off).
        $captchaRoutes = CaptchaSettings::protectedRoutes();

        $routes->group('/', ['namespace' => $namespace], static function (RouteCollection $routes) use ($authRoutes, $config, $disabledGroups, $routeFilters, $captchaRoutes): void {
            foreach ($authRoutes as $name => $row) {
                if (in_array($name, $disabledGroups, true)) {
                    continue;
                }
                if (! isset($config['except']) || ! in_array($name, $config['except'], true)) {
                    foreach ($row as $params) {
                        $options = isset($params[3])
                            ? ['as' => $params[3]]
                            : [];
                        if (is_array($routeFilters)) {
                            $filter = $routeFilters[$name] ?? $routeFilters[$params[3] ?? ''] ?? $routeFilters['*'] ?? null;
                            if ($filter !== false && $filter !== null && $filter !== []) {
                                $options['filter'] = $filter;
                            }
                        }
                        // Required authentication on account routes survives a throttle opt-out.
                        if (isset($params[4])) {
                            $filters           = (array) ($options['filter'] ?? []);
                            $options['filter'] = array_values(array_unique(array_merge([$params[4]], $filters)));
                        }
                        // CAPTCHA runs after the throttle and survives a throttle opt-out.
                        if (isset($captchaRoutes[$name]) && strtolower((string) $params[0]) === 'post' && $params[1] === $captchaRoutes[$name]) {
                            $filters           = (array) ($options['filter'] ?? []);
                            $options['filter'] = array_values(array_unique(array_merge($filters, ['captcha:' . $name])));
                        }
                        $routes->{$params[0]}($params[1], $params[2], $options);
                    }
                }
            }
        });
    }

    /**
     * Registers the optional configuration console without exposing auto routes.
     */
    public function configurationRoutes(RouteCollection $routes): void
    {
        $policy = config(AuthAdmin::class);
        if (! $policy->enabled) {
            return;
        }

        $prefix = trim($policy->routePath, '/');
        if (preg_match('/\A[a-z0-9_-]+(?:\/[a-z0-9_-]+)*\z/', $prefix) !== 1) {
            throw new InvalidArgumentException('Invalid configuration console route path.');
        }

        foreach (ConfigurationController::ROUTES as $name => [$method, $path, $handler]) {
            $route   = rtrim($prefix . '/' . $path, '/');
            $options = ['as' => $name];
            if ($method === 'post') {
                $options['filter'] = 'csrf';
            }

            $routes->{$method}($route, '\\' . ConfigurationController::class . '::' . $handler, $options);
        }
    }

    /**
     * Whether an administrator is impersonating the signed-in session user.
     * Safe to call from views and filters whatever the active authenticator.
     */
    public function isImpersonating(): bool
    {
        if (! array_key_exists('session', $this->config->authenticators)) {
            return false;
        }

        $this->ensureAuthentication();

        $session = $this->authenticate->factory('session');

        return $session instanceof Session && $session->isImpersonating();
    }

    /**
     * Returns the Model that is responsible for getting users.
     *
     * @throws AuthenticationException
     */
    public function getProvider(): UserProviderInterface
    {
        if ($this->userProvider !== null) {
            return $this->userProvider;
        }

        $className          = $this->config->userProvider;
        $this->userProvider = new $className();

        return $this->userProvider;
    }

    /**
     * Provide magic function-access to Authenticators to save use
     * from repeating code here, and to allow them to have their
     * own, additional, features on top of the required ones,
     * like "remember-me" functionality.
     *
     * @param list<string> $args
     *
     * @throws BadMethodCallException When the active authenticator has no such method.
     */
    public function __call(string $method, array $args)
    {
        $this->ensureAuthentication();

        $authenticator = $this->authenticate->factory($this->alias);

        if (method_exists($authenticator, $method)) {
            return $authenticator->{$method}(...$args);
        }

        // Fail loudly instead of silently returning null: a typo or a
        // Session-only method called on a stateless authenticator must surface
        // immediately rather than be misread as a falsy "not logged in" result.
        throw new BadMethodCallException(sprintf(
            'Method %s::%s() does not exist on the "%s" authenticator.',
            $authenticator::class,
            $method,
            $this->alias,
        ));
    }
}
