<?php
/**
 * VulnScan Scanner Engine
 *
 * Two modes:
 *  - full    : everything, including active tests that send attack payloads (SQLi, reflected XSS)
 *              and probe for sensitive files. Only for sites the user is authorized to test.
 *  - passive : a single normal page load, then analysis of what came back (headers, forms,
 *              page source). Used by the browser extension on every site the user visits.
 *
 * Every request goes through UrlGuard (SSRF protection), is pinned to the IP that was checked
 * (no DNS rebinding), only speaks HTTP/HTTPS, and follows redirects manually so each hop is
 * re-checked.
 */
require_once __DIR__ . '/includes/url_guard.php';

class ScanException extends RuntimeException {}

class ScannerEngine
{
    public const MODULES = ['sqli', 'xss', 'csrf', 'headers', 'info'];

    private const MAX_BODY  = 1048576; // 1 MB per response
    private const UA        = 'Mozilla/5.0 VulnScan/1.1';
    private const MAX_PARAMS = 5;

    private string $url;
    private array  $modules;
    private string $mode;
    private bool   $allowPrivate;

    private array  $findings = [];
    private string $body     = '';
    private array  $headers  = [];
    private string $finalUrl = '';
    private array  $target   = [];   // UrlGuard result for the final URL (pinned IP)
    private bool   $certInvalid = false;
    private string $certError   = '';

    public function __construct(string $url, array $modules, string $mode = 'full', ?bool $allowPrivate = null)
    {
        $this->url          = $url;
        $this->modules      = array_values(array_intersect(self::MODULES, $modules));
        $this->mode         = $mode === 'passive' ? 'passive' : 'full';
        $this->allowPrivate = $allowPrivate ?? ALLOW_PRIVATE_TARGETS;
    }

    public function getFinalUrl(): string { return $this->finalUrl; }

    /**
     * @throws TargetBlockedException when the target is not allowed
     * @throws ScanException          when the target cannot be fetched
     */
    public function run(): array
    {
        $res = $this->request($this->url, true);

        // Certificate problem: record it, then continue without verification so the scan can finish
        if ($res['errno'] && in_array($res['errno'], [35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91], true)) {
            $this->certInvalid = true;
            $this->certError   = $res['error'];
            $res = $this->request($res['final_url'], false);
        }
        if ($res['errno'] || $res['status'] === 0) {
            throw new ScanException('Target could not be reached: ' . ($res['error'] ?: 'no response'));
        }

        $this->body     = $res['body'];
        $this->headers  = $res['headers'];
        $this->finalUrl = $res['final_url'];
        $this->target   = $res['target'];

        if ($this->certInvalid) {
            $this->add(
                'Invalid TLS Certificate', 'High',
                "The HTTPS certificate could not be verified ({$this->certError}). Browsers show a warning and visitors are exposed to man-in-the-middle attacks.",
                'Install a valid certificate from a trusted CA (e.g. free from Let\'s Encrypt) that matches the hostname, is not expired and includes the full chain.'
            );
        }

        if (in_array('headers', $this->modules, true)) $this->checkSecurityHeaders();
        if (in_array('sqli',    $this->modules, true)) $this->checkSQLi();
        if (in_array('xss',     $this->modules, true)) $this->checkXSS();
        if (in_array('csrf',    $this->modules, true)) $this->checkCSRF();
        if (in_array('info',    $this->modules, true)) $this->checkInfoDisclosure();

        return $this->findings;
    }

    private function isFull(): bool { return $this->mode === 'full'; }

    // ── HTTP layer ───────────────────────────────────────────────────────────

    /**
     * GET with manual, re-validated redirects.
     * @return array{status:int, headers:array, body:string, errno:int, error:string, final_url:string, target:array}
     */
    private function request(string $url, bool $verifyTls, int $maxRedirects = 3): array
    {
        for ($hop = 0; $hop <= $maxRedirects; $hop++) {
            $target = UrlGuard::check($url, $this->allowPrivate);
            [$ch, $state] = $this->makeHandle($url, $target, $verifyTls, 8);
            curl_exec($ch);
            $r = $this->collect($ch, $state);
            curl_close($ch);
            $r['final_url'] = $url;
            $r['target']    = $target;

            if ($r['errno']) return $r;
            if (in_array($r['status'], [301, 302, 303, 307, 308], true) && !empty($r['headers']['location'])) {
                $url = self::resolveUrl($url, $r['headers']['location']);
                continue;
            }
            return $r;
        }
        throw new ScanException('Target redirected too many times.');
    }

    /**
     * Runs several GETs in parallel against the already-validated final host. No redirects.
     * URLs on any other host are skipped (never requested).
     * @param string[] $urls
     * @return array<int|string, array{status:int, headers:array, body:string, errno:int, error:string}>
     */
    private function parallel(array $urls, int $timeout = 6): array
    {
        $mh = curl_multi_init();
        $handles = [];
        foreach ($urls as $key => $url) {
            $host = strtolower(trim((string)parse_url($url, PHP_URL_HOST), '[]'));
            $port = (int)(parse_url($url, PHP_URL_PORT) ?: ($this->target['scheme'] === 'https' ? 443 : 80));
            if ($host !== $this->target['host'] || $port !== $this->target['port']) continue;

            [$ch, $state] = $this->makeHandle($url, $this->target, false, $timeout);
            curl_multi_add_handle($mh, $ch);
            $handles[$key] = [$ch, $state];
        }

        do {
            $status = curl_multi_exec($mh, $active);
            if ($active && curl_multi_select($mh, 1.0) === -1) usleep(20000);
        } while ($active && $status === CURLM_OK);

        $out = [];
        foreach ($handles as $key => [$ch, $state]) {
            $out[$key] = $this->collect($ch, $state);
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
        }
        curl_multi_close($mh);
        return $out;
    }

    private function makeHandle(string $url, array $target, bool $verifyTls, int $timeout): array
    {
        $state = new stdClass();
        $state->headers = [];
        $state->body    = '';

        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL             => $url,
            CURLOPT_RESOLVE         => [UrlGuard::resolveEntry($target)],
            CURLOPT_PROTOCOLS       => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION  => false,
            CURLOPT_TIMEOUT         => $timeout,
            CURLOPT_CONNECTTIMEOUT  => 4,
            CURLOPT_SSL_VERIFYPEER  => $verifyTls,
            CURLOPT_SSL_VERIFYHOST  => $verifyTls ? 2 : 0,
            CURLOPT_USERAGENT       => self::UA,
            CURLOPT_ENCODING        => '',
            CURLOPT_HEADERFUNCTION  => function ($ch, string $line) use ($state): int {
                if (stripos($line, 'HTTP/') === 0) {
                    $state->headers = []; // new response block (e.g. after 100 Continue)
                } elseif (($pos = strpos($line, ':')) !== false) {
                    $name  = strtolower(trim(substr($line, 0, $pos)));
                    $value = trim(substr($line, $pos + 1));
                    $state->headers[$name] = isset($state->headers[$name])
                        ? $state->headers[$name] . ', ' . $value : $value;
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION   => function ($ch, string $data) use ($state): int {
                if (strlen($state->body) >= self::MAX_BODY) return 0; // stop downloading
                $state->body .= $data;
                return strlen($data);
            },
        ]);
        return [$ch, $state];
    }

    private function collect($ch, stdClass $state): array
    {
        $errno = curl_errno($ch);
        if ($errno === 23 && $state->body !== '') $errno = 0; // we aborted on purpose at MAX_BODY
        return [
            'status'  => (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE),
            'headers' => $state->headers,
            'body'    => $state->body,
            'errno'   => $errno,
            'error'   => $errno ? curl_error($ch) : '',
        ];
    }

    private static function resolveUrl(string $base, string $rel): string
    {
        if (preg_match('#^[a-z][a-z0-9+.\-]*:#i', $rel)) return $rel;
        $b      = parse_url($base);
        $scheme = $b['scheme'] ?? 'http';
        if (str_starts_with($rel, '//')) return $scheme . ':' . $rel;
        $origin = $scheme . '://' . $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
        $path   = $b['path'] ?? '/';
        if (str_starts_with($rel, '/')) return $origin . $rel;
        if (str_starts_with($rel, '?')) return $origin . $path . $rel;
        return $origin . substr($path, 0, strrpos($path, '/') + 1) . $rel;
    }

    /** Rebuilds the final URL with a different query string, keeping scheme, host, port and path. */
    private function urlWithQuery(array $query): string
    {
        $p = parse_url($this->finalUrl);
        return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '')
            . ($p['path'] ?? '/') . ($query ? '?' . http_build_query($query) : '');
    }

    private function origin(): string
    {
        $p = parse_url($this->finalUrl);
        return $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    }

    /** Scalar query parameters of the final URL (max MAX_PARAMS), or a default when there are none. */
    private function testParams(array $default): array
    {
        parse_str((string)parse_url($this->finalUrl, PHP_URL_QUERY), $params);
        $params = array_filter($params, 'is_scalar');
        return $params ? array_slice($params, 0, self::MAX_PARAMS, true) : $default;
    }

    private function add(string $type, string $sev, string $desc, string $rem): void
    {
        $this->findings[] = ['type' => $type, 'severity' => $sev, 'description' => $desc, 'remediation' => $rem];
    }

    // ── 1. Security headers (passive) ────────────────────────────────────────
    private function checkSecurityHeaders(): void
    {
        $isHttps = parse_url($this->finalUrl, PHP_URL_SCHEME) === 'https';
        $csp = $this->headers['content-security-policy'] ?? '';
        if ($csp === '' && preg_match('/<meta[^>]+http-equiv=["\']?content-security-policy["\']?[^>]*content=["\']([^"\']+)/i', $this->body, $m)) {
            $csp = $m[1];
        }

        // Missing headers are hardening gaps, not proven vulnerabilities, so they top out at Medium
        // (in line with securityheaders.com / Mozilla Observatory). High/Critical is kept for real flaws.
        if (!isset($this->headers['x-frame-options']) && stripos($csp, 'frame-ancestors') === false) {
            $this->add('X-Frame-Options Missing', 'Medium',
                'Neither X-Frame-Options nor a CSP frame-ancestors directive is set. The site may be vulnerable to Clickjacking — an attacker can embed the page in an invisible iframe and trick users into clicking malicious elements.',
                'Add: X-Frame-Options: SAMEORIGIN (or DENY), or the CSP directive frame-ancestors \'self\'. In Apache: Header always set X-Frame-Options "SAMEORIGIN"');
        }
        if ($csp === '' && !empty($this->headers['content-security-policy-report-only'])) {
            $this->add('CSP in Report-Only Mode', 'Low',
                'A Content-Security-Policy-Report-Only header is set: the policy is monitored and violations are reported, but it is not enforced, so it does not yet block injected scripts.',
                'Once the reports are clean, send the same policy as an enforcing Content-Security-Policy header.');
        } elseif ($csp === '') {
            $this->add('Content-Security-Policy Missing', 'Medium',
                'No Content-Security-Policy header found. Without CSP the browser cannot restrict which scripts, styles or resources load, which makes any XSS flaw easier to exploit.',
                "Add a strict CSP: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'");
        }
        if ($isHttps) {
            if (!isset($this->headers['strict-transport-security'])) {
                $this->add('HSTS Missing', 'Low',
                    'Strict-Transport-Security is absent. Attackers can perform SSL-stripping MITM attacks to downgrade HTTPS connections to HTTP. (Browsers still enforce HTTPS for domains on the built-in HSTS preload list.)',
                    'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
            }
        } else {
            $this->add('Site Not Served Over HTTPS', 'Medium',
                'The page is delivered over plain HTTP (no redirect to HTTPS). Everything users send or receive, including passwords and session cookies, can be read or changed on the network.',
                'Install a TLS certificate, redirect all HTTP traffic to HTTPS (301), then add a Strict-Transport-Security header.');
        }
        if (!isset($this->headers['x-content-type-options'])) {
            $this->add('X-Content-Type-Options Missing', 'Low',
                'The X-Content-Type-Options header is not set. Browsers may MIME-sniff responses and execute content as a different type, enabling content injection attacks.',
                'Add: X-Content-Type-Options: nosniff');
        }
        if (!isset($this->headers['referrer-policy']) && !preg_match('/<meta[^>]+name=["\']?referrer["\']?/i', $this->body)) {
            $this->add('Referrer-Policy Missing', 'Low',
                'No Referrer-Policy header. Sensitive URL parameters may leak to third-party sites via the HTTP Referer header.',
                'Add: Referrer-Policy: strict-origin-when-cross-origin');
        }
    }

    // ── 2. SQL injection (active, full mode only) ────────────────────────────
    private function checkSQLi(): void
    {
        if (!$this->isFull()) return;

        $params   = $this->testParams(['id' => '1']);
        $payloads = ["'", "' OR '1'='1'--", "1 AND 1=CONVERT(int,@@version)--"];
        $dbErrors = [
            'you have an error in your sql syntax', 'warning: mysql_', 'mysqli_sql_exception', 'sqlstate[',
            'unclosed quotation mark', 'quoted string not properly terminated', 'ora-01756',
            'microsoft ole db', 'odbc sql server driver', 'pg_query():', 'sqlite3::', 'syntax error or access violation',
        ];
        // Ignore error strings the normal page already contains (would be a false positive)
        $baseline = strtolower($this->body);
        $dbErrors = array_filter($dbErrors, fn($e) => strpos($baseline, $e) === false);

        $urls = $meta = [];
        foreach ($params as $name => $orig) {
            foreach ($payloads as $payload) {
                $q = $params;
                $q[$name] = $payload;          // one parameter at a time, others keep real values
                $urls[] = $this->urlWithQuery($q);
                $meta[] = [$name, $payload];
            }
        }

        foreach ($this->parallel($urls) as $i => $res) {
            $body = strtolower($res['body']);
            foreach ($dbErrors as $err) {
                if (strpos($body, $err) !== false) {
                    [$name, $payload] = $meta[$i];
                    $this->add('SQL Injection', 'Critical',
                        "SQL Injection detected in parameter \"{$name}\". Payload `{$payload}` triggered a database error matching \"{$err}\". The application appears to concatenate user input directly into SQL queries.",
                        'Use PDO/MySQLi prepared statements exclusively. Never interpolate user input into SQL. Disable detailed DB error messages in production and consider a WAF.');
                    return;
                }
            }
        }
    }

    // ── 3. XSS (reflection is active/full only; DOM sink check is passive) ───
    private function checkXSS(): void
    {
        if ($this->isFull()) {
            $params = $this->testParams(['q' => 'test', 'search' => 'test']);
            $token  = 'vs' . bin2hex(random_bytes(4));   // unique marker, so a match is really ours
            $payloads = ["<script>alert('{$token}')</script>", "\"><svg onload=alert('{$token}')>"];

            $urls = $meta = [];
            foreach ($params as $name => $orig) {
                foreach ($payloads as $payload) {
                    $q = $params;
                    $q[$name] = $payload;
                    $urls[] = $this->urlWithQuery($q);
                    $meta[] = [$name, $payload];
                }
            }
            foreach ($this->parallel($urls) as $i => $res) {
                [$name, $payload] = $meta[$i];
                if (strpos($res['body'], $payload) !== false) {
                    $this->add('Cross-Site Scripting (XSS)', 'High',
                        "Reflected XSS detected in parameter \"{$name}\". Payload `{$payload}` was reflected back unencoded in the HTML response.",
                        'Encode all output with htmlspecialchars() (or your framework\'s auto-escaping). Implement a Content-Security-Policy.');
                    break;
                }
            }
        }

        foreach (['document.write(', '.innerHTML =', '.innerHTML=', 'eval(location', 'eval(document.location'] as $sink) {
            if (stripos($this->body, $sink) !== false) {
                $this->add('Potential DOM-Based XSS', 'Medium',
                    "Dangerous JavaScript sink `{$sink}` found in page source. If user-controlled data flows into this sink, DOM-based XSS is possible. Verify manually.",
                    'Replace document.write() and innerHTML with textContent/createElement. Enforce a strict Content-Security-Policy.');
                break;
            }
        }
    }

    // ── 4. CSRF (passive) ────────────────────────────────────────────────────
    private function checkCSRF(): void
    {
        if (!preg_match_all('#<form\b([^>]*)>(.*?)</form>#is', $this->body, $forms, PREG_SET_ORDER)) return;

        $post = $missing = 0;
        foreach ($forms as [, $attrs, $inner]) {
            if (!preg_match('/\bmethod\s*=\s*["\']?post\b/i', $attrs)) continue;
            $post++;
            // Token must be inside this form, not just somewhere on the page
            if (!preg_match('/name\s*=\s*["\']?[^"\'\s>]*(csrf|xsrf|_token|authenticity|nonce|requestverificationtoken)/i', $inner)) {
                $missing++;
            }
        }

        if ($missing > 0) {
            $this->add('Cross-Site Request Forgery (CSRF)', 'High',
                "{$missing} of {$post} POST form(s) on this page have no detectable anti-CSRF token. Authenticated users could be tricked into submitting unintended state-changing requests. (Heuristic: verify that the server does not rely on another protection.)",
                'Add a unique, unpredictable CSRF token to every state-changing form and validate it server-side. Set session cookies with SameSite=Lax or Strict.');
        }
    }

    // ── 5. Information disclosure ────────────────────────────────────────────
    private function checkInfoDisclosure(): void
    {
        if (!empty($this->headers['server']) && preg_match('/\d+\.\d+/', $this->headers['server'])) {
            $this->add('Server Version Disclosure', 'Medium',
                "Server header exposes version: \"{$this->headers['server']}\". Attackers can look up CVEs for this exact version.",
                'Apache: ServerTokens Prod | Nginx: server_tokens off | IIS: remove via URL Rewrite or custom headers.');
        }
        if (!empty($this->headers['x-powered-by'])) {
            $this->add('Technology Disclosure (X-Powered-By)', 'Low',
                "X-Powered-By header reveals: \"{$this->headers['x-powered-by']}\". Aids fingerprinting for targeted attacks.",
                'PHP: expose_php = Off in php.ini | Express: app.disable("x-powered-by") | Remove via web server config.');
        }

        if ($this->isFull()) $this->checkSensitivePaths();

        // Email address in source — skip asset names like logo@2x.png and placeholder domains
        if (preg_match_all('/[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/', $this->body, $m)) {
            foreach ($m[0] as $email) {
                if (preg_match('/\.(png|jpe?g|gif|svg|webp|avif|ico|css|js|woff2?)$/i', $email)) continue;
                if (preg_match('/@(example\.(com|org|net)|domain\.com|email\.com|sentry\.io)$/i', $email)) continue;
                $this->add('Email Address Disclosure', 'Low',
                    "Email address `{$email}` found in page source. Can be harvested for phishing or spam.",
                    'Use contact forms instead of plain-text emails. Obfuscate if display is required.');
                break;
            }
        }

        // Internal IP in source (each octet validated, so version strings like 10.999.1.1 don't match)
        if (preg_match_all('/\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b/', $this->body, $m)) {
            foreach ($m[0] as $ip) {
                if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) continue;
                $this->add('Internal IP Address Disclosure', 'Medium',
                    "Private IP `{$ip}` found in page response. Reveals internal network topology to attackers.",
                    'Audit application code and reverse proxy configs to prevent internal IPs from leaking into public responses.');
                break;
            }
        }
    }

    /** Active: probes well-known sensitive files. A hit requires HTTP 200 AND matching content. */
    private function checkSensitivePaths(): void
    {
        $paths = [
            '/.env'               => ['Environment config (.env)',  '/^\s*[A-Z][A-Z0-9_]*\s*=/m',     'Critical'],
            '/.git/HEAD'          => ['Git repository',             '/^ref:\s*refs\//m',               'Critical'],
            '/.git/config'        => ['Git repository config',      '/\[core\]/',                      'Critical'],
            '/wp-config.php'      => ['WordPress config source',    '/DB_PASSWORD/',                   'Critical'],
            '/wp-config.php.bak'  => ['WordPress config backup',    '/DB_PASSWORD/',                   'Critical'],
            '/backup.sql'         => ['Database backup',            '/(CREATE TABLE|INSERT INTO)/i',   'Critical'],
            '/phpinfo.php'        => ['PHP info page',              '/phpinfo\(\)|PHP Version \d/',    'High'],
            '/server-status'      => ['Apache server-status page',  '/Apache Server Status/i',         'Medium'],
            '/admin'              => ['Admin login page',           '/type\s*=\s*["\']?password/i',   'Low'],
        ];

        // Check the web root and, if the target lives in a sub-folder, that folder too
        $bases = [''];
        $dir = rtrim(substr($p = (parse_url($this->finalUrl, PHP_URL_PATH) ?: '/'), 0, strrpos($p, '/') + 1), '/');
        if ($dir !== '') $bases[] = $dir;

        $origin = $this->origin();
        $urls = ['baseline' => $origin . $bases[count($bases) - 1] . '/vulnscan-' . bin2hex(random_bytes(6)) . '.txt'];
        $meta = [];
        foreach ($bases as $base) {
            foreach ($paths as $path => $info) {
                $urls[$base . $path] = $origin . $base . $path;
                $meta[$base . $path] = $info;
            }
        }

        $results  = $this->parallel($urls, 5);
        $baseline = $results['baseline'] ?? ['status' => 0, 'body' => ''];
        unset($results['baseline']);

        foreach ($results as $fullPath => $res) {
            [$label, $signature, $sev] = $meta[$fullPath];
            if ($res['status'] !== 200 || !preg_match($signature, $res['body'])) continue;
            // Soft-404 sites answer every path with the same page: ignore if the random path matches too
            if ($baseline['status'] === 200 && preg_match($signature, $baseline['body'])) continue;

            $this->add("Sensitive Path Exposed: {$fullPath}", $sev,
                "{$label} at `{$fullPath}` is publicly accessible (HTTP 200 with matching content). This may expose credentials, source code, or server configuration.",
                "Block access to `{$fullPath}` in your web server config, move sensitive files outside the web root, or require authentication / IP restrictions.");
        }
    }
}
