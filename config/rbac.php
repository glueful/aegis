<?php

return [
    'routes' => [
        // Route switch (framework ^1.96): when false, none of the /rbac/* HTTP routes register.
        // The RBAC services, permission provider and CLI commands stay available, for hosts
        // that mount their own API. Part of the route cache's signature.
        'enabled' => env('AEGIS_ROUTES_ENABLED', true),
    ],
];
