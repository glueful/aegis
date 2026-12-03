<?php

declare(strict_types=1);

namespace Glueful\Extensions\Aegis\Services;

use Glueful\Bootstrap\ApplicationContext;
use Glueful\Extensions\ServiceProvider;
use Glueful\Extensions\Aegis\AegisPermissionProvider;
use Glueful\Extensions\Aegis\IdentityClaimsProvider;
use Glueful\Extensions\Aegis\UserRoleEnricher;
use Glueful\Extensions\Aegis\Repositories\RoleRepository;
use Glueful\Extensions\Aegis\Repositories\PermissionRepository;
use Glueful\Extensions\Aegis\Repositories\UserRoleRepository;
use Glueful\Extensions\Aegis\Repositories\UserPermissionRepository;
use Glueful\Extensions\Aegis\Repositories\RolePermissionRepository;
use Glueful\Extensions\Aegis\Services\RoleService;
use Glueful\Extensions\Aegis\Services\PermissionAssignmentService;
use Glueful\Extensions\Aegis\Services\AuditService;
use Glueful\Extensions\Aegis\Controllers\PermissionController;
use Glueful\Extensions\Aegis\Controllers\RoleController;
use Glueful\Extensions\Aegis\Controllers\UserRoleController;

class AegisServiceProvider extends ServiceProvider
{
    private static ?string $cachedVersion = null;

    /**
     * Read the extension version from composer.json (cached)
     */
    public static function composerVersion(): string
    {
        if (self::$cachedVersion === null) {
            $path = __DIR__ . '/../../composer.json';
            $contents = file_get_contents($path);
            $composer = $contents !== false ? json_decode($contents, true) : null;
            // The version lives under extra.glueful.version (the manifest the loader reads);
            // fall back to a top-level `version` for safety.
            $version = is_array($composer)
                ? ($composer['extra']['glueful']['version'] ?? $composer['version'] ?? null)
                : null;
            self::$cachedVersion = is_string($version) ? $version : '0.0.0';
        }

        return self::$cachedVersion;
    }

    public static function services(): array
    {
        return [
            // Repos are injected with the ApplicationContext (constructor arg 2; arg 1 is the
            // optional Connection, left null to use the shared one). Without it,
            // BaseRepository::dispatchEvent() no-ops, so RBAC domain events fired from the
            // service/controller layer (which receive these DI-built repos) would silently never
            // dispatch — only the provider, which builds its own context-bearing repos, would.
            RoleRepository::class => [
                'class' => RoleRepository::class,
                'shared' => true,
                'arguments' => [null, '@' . ApplicationContext::class],
            ],
            PermissionRepository::class => [
                'class' => PermissionRepository::class,
                'shared' => true,
                'arguments' => [null, '@' . ApplicationContext::class],
            ],
            UserRoleRepository::class => [
                'class' => UserRoleRepository::class,
                'shared' => true,
                'arguments' => [null, '@' . ApplicationContext::class],
            ],
            UserPermissionRepository::class => [
                'class' => UserPermissionRepository::class,
                'shared' => true,
                'arguments' => [null, '@' . ApplicationContext::class],
            ],
            RolePermissionRepository::class => [
                'class' => RolePermissionRepository::class,
                'shared' => true,
                'arguments' => [null, '@' . ApplicationContext::class],
            ],

            RoleService::class => [
                'class' => RoleService::class,
                'shared' => true,
                'arguments' => [
                    '@' . RoleRepository::class,
                    '@' . UserRoleRepository::class,
                    // The same shared instance boot() activates on permission.manager —
                    // privilege mutations must invalidate its decision caches.
                    '@' . AegisPermissionProvider::class,
                ],
            ],
            PermissionAssignmentService::class => [
                'class' => PermissionAssignmentService::class,
                'shared' => true,
                'arguments' => [
                    '@' . PermissionRepository::class,
                    '@' . UserPermissionRepository::class,
                    '@' . RoleRepository::class,
                    '@' . UserRoleRepository::class,
                    '@' . RolePermissionRepository::class,
                    '@' . AegisPermissionProvider::class,
                ],
            ],
            AuditService::class => ['class' => AuditService::class, 'shared' => true, 'autowire' => true],

            // RBAC permission gate for the (fluent) management routes. Aliased 'aegis_permission'
            // so routes can require a specific permission via ->middleware('aegis_permission:<slug>').
            \Glueful\Extensions\Aegis\Http\RequirePermission::class => [
                'class' => \Glueful\Extensions\Aegis\Http\RequirePermission::class,
                'shared' => true,
                'autowire' => true,
                'alias' => ['aegis_permission'],
            ],

            AegisPermissionProvider::class => ['class' => AegisPermissionProvider::class, 'shared' => true, 'autowire' => true],

            // Folds Aegis role claims into the authenticated identity post-auth. Tagged
            // 'identity.claims_provider' so core's IdentityResolver collects + invokes it (same
            // mechanism as console.commands). Needs UserRoleRepository injected.
            IdentityClaimsProvider::class => [
                'class' => IdentityClaimsProvider::class,
                'shared' => true,
                'arguments' => ['@' . UserRoleRepository::class],
                'tags' => ['identity.claims_provider'],
            ],

            // Attaches each user's roles to user RECORDS the identity store returns (the /users list,
            // /users/{uuid}, /me). Tagged 'users.record_enricher' so glueful/users collects it without
            // depending on Aegis — the read-side symmetric of the claims provider above.
            UserRoleEnricher::class => [
                'class' => UserRoleEnricher::class,
                'shared' => true,
                'arguments' => ['@' . UserRoleRepository::class],
                'tags' => ['users.record_enricher'],
            ],

            // Controllers
            PermissionController::class => [
                'class' => PermissionController::class,
                'shared' => true,
                'arguments' => [
                    '@' . PermissionAssignmentService::class,
                    '@' . PermissionRepository::class,
                    '@' . UserPermissionRepository::class,
                    '@' . AuditService::class,
                ],
            ],
            RoleController::class => [
                'class' => RoleController::class,
                'shared' => true,
                'arguments' => [
                    '@' . RoleService::class,
                    '@' . RoleRepository::class,
                    '@' . RolePermissionRepository::class,
                    '@' . AuditService::class,
                ],
            ],
            UserRoleController::class => [
                'class' => UserRoleController::class,
                'shared' => true,
                'arguments' => [
                    '@' . RoleService::class,
                    '@' . PermissionAssignmentService::class,
                    '@' . UserRoleRepository::class,
                    '@' . AuditService::class,
                ],
            ],
        ];
    }

    /**
     * The route switches src/routes.php registers behind: `config key => default`, matching
     * config/rbac.php. A switch (not an `if (config(...))` around loadRoutesFrom()) puts the value
     * in the cached route table's signature, so flipping it rebuilds the table instead of serving
     * stale routes.
     *
     * @var array<string, bool>
     */
    public const ROUTE_SWITCHES = [
        'rbac.routes.enabled' => true,
    ];

    public function register(ApplicationContext $context): void
    {
        $this->mergeConfig('rbac', require __DIR__ . '/../../config/rbac.php');
        foreach (self::ROUTE_SWITCHES as $key => $default) {
            $this->declareRouteSwitch($key, $default);
        }
    }

    public function boot(ApplicationContext $context): void
    {
        // 1) Register metadata first so CLI diagnostics always work
        try {
            $this->app->get(\Glueful\Extensions\ExtensionManager::class)->registerMeta(self::class, [
                'slug' => 'aegis',
                'name' => 'Aegis',
                'version' => self::composerVersion(),
                'description' => 'Modern, hierarchical role-based access control system',
            ]);
        } catch (\Throwable $e) {
            error_log('[Aegis] metadata registration failed: ' . $e->getMessage());
        }

        // 1.5) Discover CLI commands (e.g. aegis:bootstrap-admin) before any early-return below —
        //      the bootstrap command is run precisely when RBAC isn't fully set up yet.
        try {
            $this->discoverCommands('Glueful\\Extensions\\Aegis\\Console', __DIR__ . '/../Console');
        } catch (\Throwable $e) {
            error_log('[Aegis] command discovery failed: ' . $e->getMessage());
        }

        // 2) Load routes (executes file) — guard to avoid aborting boot. The file gates itself
        //    on the `rbac.routes.enabled` route switch (ROUTE_SWITCHES above).
        try {
            $this->loadRoutesFrom(__DIR__ . '/../routes.php');
        } catch (\Throwable $e) {
            error_log('[Aegis] Failed to load routes: ' . $e->getMessage());
            $env = (string)($_ENV['APP_ENV'] ?? (getenv('APP_ENV') !== false ? getenv('APP_ENV') : 'production'));
            if ($env !== 'production') {
                throw $e; // fail fast in non-production
            }
        }

        // 3) Migrations are declared by the composer manifest (extra.glueful.migrations) —
        //    the container factory is the sole registrar; providers register nothing.

        // Permission provider wiring only if RBAC tables exist.
        try {
            if (!$this->tablesExist()) {
                // On an INSTALLED host this is a real problem: until the provider activates,
                // PermissionManager has no provider and every permission check default-denies
                // (or, worse, an app expecting RBAC silently gets none). Not fatal: install order
                // is `require` then `migrate:run`. Before first run (no security keys yet) it is
                // simply the expected state — the installer creates these tables — so stay quiet.
                if (self::shouldWarnAboutMissingRbacTables(base_path($context))) {
                    error_log(
                        '[Aegis] WARNING: RBAC tables not found -- the permission provider is NOT active '
                        . 'and permission checks will default-deny. Run `php glueful migrate:run` to enable RBAC.'
                    );
                }
                return;
            }

            $provider = $this->app->get(AegisPermissionProvider::class);
            $config = config($context, 'rbac', []);
            $providerConfig = [
                'cache_enabled' => $config['permissions']['cache_enabled'] ?? true,
                'cache_ttl' => $config['permissions']['cache_ttl'] ?? 3600,
                'cache_prefix' => $config['permissions']['cache_prefix'] ?? 'rbac:',
                'enable_hierarchy' => $config['roles']['inherit_permissions'] ?? true,
                'enable_inheritance' => $config['permissions']['inheritance_enabled'] ?? true,
                'max_hierarchy_depth' => $config['roles']['max_hierarchy_depth'] ?? 10,
            ];

            if (!$this->app->has('permission.manager')) {
                error_log(
                    '[Aegis] WARNING: permission.manager is unavailable during boot -- the RBAC '
                    . 'permission provider is NOT active and permission checks will default-deny.'
                );
                return;
            }

            $manager = $this->app->get('permission.manager');
            $manager->registerProviders(['rbac' => $provider]);
            $manager->setProvider($provider, $providerConfig);
        } catch (\Throwable $e) {
            // The tables exist but the provider could not be activated (e.g. core permissions
            // not seeded). Silently degrading to default-deny would hide a real misconfiguration,
            // so log loudly and -- outside production -- fail loud so it is caught immediately.
            error_log(
                '[Aegis] ERROR: the RBAC permission provider FAILED to activate; permission checks '
                . 'will default-deny until fixed: ' . $e->getMessage()
            );
            if (!$this->isProduction()) {
                throw new \RuntimeException(
                    'Aegis RBAC permission provider failed to activate: ' . $e->getMessage()
                    . ' (RBAC tables exist, so this is a misconfiguration -- e.g. core permissions '
                    . 'not seeded; run `php glueful migrate:run`).',
                    0,
                    $e
                );
            }
        }
    }

    private function isProduction(): bool
    {
        $env = $_ENV['APP_ENV'] ?? (getenv('APP_ENV') !== false ? getenv('APP_ENV') : 'production');

        return (string) $env === 'production';
    }

    /**
     * Missing RBAC tables deserve a warning only once the app has been installed (all three
     * security keys present — framework `InstallState::isInstalled()`); before that they are the
     * expected pre-provision state.
     */
    public static function shouldWarnAboutMissingRbacTables(string $basePath): bool
    {
        return (new \Glueful\Installer\InstallState($basePath))->isInstalled();
    }

    private function tablesExist(): bool
    {
        try {
            $connection = new \Glueful\Database\Connection();
            $schema = $connection->getSchemaBuilder();
            return $schema->hasTable('roles') && $schema->hasTable('permissions') && $schema->hasTable('role_permissions');
        } catch (\Exception $e) {
            return false;
        }
    }
}
