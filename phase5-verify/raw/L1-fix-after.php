<?php
// L1 AFTER-FIX harness. Mirrors the remediated Pusher::getAccessCheckCommandForTopic (argv array,
// strtr single-pass substitution) + the remediated sink (Symfony Process with an argv array, NO shell).
// Run inside the EspoCRM 9.0.0 image so the real Symfony\Component\Process is autoloaded:
//   docker run --rm --entrypoint php -v "$PWD/phase5-verify/raw:/t" -w /t \
//     espocrm/espocrm:9.0.0-apache /t/L1-fix-after.php
//
// Three cases, same container, same payload as raw/L1-cmdi-poc.php:
//   1. BENIGN topic through the FIXED code (regression: the access check still gets clean arguments).
//   2. MALICIOUS topic through the ORIGINAL code (positive control: proves the payload is live here).
//   3. MALICIOUS topic through the FIXED code (the fix: no shell, the injected command must NOT run).
// The 'php command.php' program is replaced by /usr/bin/printf (fixed code) or the shell builtin
// 'true' (original code), so nothing runs against an EspoCRM instance.

foreach (['/var/www/html/vendor/autoload.php', '/usr/src/espocrm/vendor/autoload.php'] as $autoload) {
    if (file_exists($autoload)) { require $autoload; break; }
}
use Symfony\Component\Process\Process;

$categoriesData = [
    'recordUpdate' => [
        'paramList' => ['scope', 'id'],
        'accessCheckCommand' => 'AclCheck --userId=:userId --scope=:scope --id=:id --action=read',
    ],
];

function getCategoryData(string $topicId, array $c): array {
    $arr = explode('.', $topicId); $cat = $arr[0];
    if (array_key_exists($cat, $c)) return $c[$cat];
    if (array_key_exists($topicId, $c)) return $c[$topicId];
    return [];
}
function getParamsFromTopicId(string $topicId, array $c): array {
    $arr = explode('.', $topicId); $data = getCategoryData($topicId, $c); $p = [];
    if (array_key_exists('paramList', $data)) foreach ($data['paramList'] as $i => $it) $p[$it] = $arr[$i + 1] ?? '';
    return $p;
}
// ---- remediated builder (argv array, strtr) - same as the patch ----
function buildArgv(string $topicId, string $userId, array $c): ?array {
    $params = getParamsFromTopicId($topicId, $c);
    $params['userId'] = $userId;
    $data = getCategoryData($topicId, $c);
    if (!array_key_exists('accessCheckCommand', $data)) return null;
    $replacements = [];
    foreach ($params as $k => $v) $replacements[':' . $k] = (string) $v;
    $argv = ['command.php'];
    foreach (explode(' ', $data['accessCheckCommand']) as $tok) $argv[] = strtr($tok, $replacements);
    return $argv;
}
// ---- original builder (sequential str_replace + escapeshellarg) - Pusher.php:262-270 at edc39c2 ----
function buildOriginal(string $topicId, string $userId, array $c, string $php): ?string {
    $params = getParamsFromTopicId($topicId, $c);
    $params['userId'] = $userId;
    $data = getCategoryData($topicId, $c);
    if (!array_key_exists('accessCheckCommand', $data)) return null;
    $command = $php . " command.php " . $data['accessCheckCommand'];
    foreach ($params as $key => $value) $command = str_replace(':' . $key, escapeshellarg($value), $command);
    return $command;
}
function runFixed(array $argv): string {
    $pa = $argv; array_shift($pa);                       // drop 'command.php'; printf stands in for php
    $p = new Process(array_merge(['/usr/bin/printf', '[%s]\n'], $pa));
    $p->run();
    return $p->getOutput();
}
function dumpArgv(array $argv): void {
    foreach ($argv as $i => $a) echo "  [$i] " . var_export($a, true) . "\n";
}

$userId = '507f1f77bcf86cd799439011';
$marker = '/tmp/PWNED';
$evil = 'recordUpdate.:id.; id > /tmp/PWNED ; echo ';

echo "PHP " . PHP_VERSION . ", Symfony Process from " . (new ReflectionClass(Process::class))->getFileName() . "\n";

echo "\n===== 1. BENIGN topic, FIXED code (regression) =====\n";
$t = 'recordUpdate.Account.5a1b2c3d';
$argv = buildArgv($t, $userId, $categoriesData);
echo "topicId : $t\nargv    :\n"; dumpArgv($argv);
echo "arguments received by the program (one per line, in brackets):\n" . runFixed($argv);

echo "\n===== 2. MALICIOUS topic, ORIGINAL code (positive control) =====\n";
@unlink($marker);
$cmd = buildOriginal($evil, $userId, $categoriesData, 'true');
echo "topicId : $evil\ncommand : $cmd\n";
shell_exec($cmd);
echo "$marker exists? " . (file_exists($marker) ? "YES -> injected command ran: " . trim(file_get_contents($marker)) : "no") . "\n";

echo "\n===== 3. MALICIOUS topic, FIXED code =====\n";
@unlink($marker);
$argv = buildArgv($evil, $userId, $categoriesData);
echo "topicId : $evil\nargv    :\n"; dumpArgv($argv);
echo "arguments received by the program (one per line, in brackets):\n" . runFixed($argv);
echo "$marker exists? " . (file_exists($marker) ? "YES -> FIX FAILED" : "no -> the injected command did not run") . "\n";
