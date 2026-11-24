import {defineConfig} from '@playwright/test';

export default defineConfig({
    testDir: 'tests/browser',
    // The tests share one server, and each one uses its own user.
    workers: 1,
    use: {baseURL: 'http://127.0.0.1:8765'},
    webServer: {
        command: 'php -S 127.0.0.1:8765 tests/browser/server.php',
        url: 'http://127.0.0.1:8765/ping',
        reuseExistingServer: false,
        timeout: 30000,
    },
});
