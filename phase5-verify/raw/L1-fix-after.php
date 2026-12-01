<?php
// L1 AFTER-FIX harness. Mirrors the remediated Pusher::getAccessCheckCommandForTopic (argv array,
// strtr single-pass substitution) + the remediated sink (Symfony Process with an argv array, NO shell).
// Run inside the espocrm container so the real Symfony\Component\Process is autoloaded.

require '/var/www/html/vendor/autoload.php';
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
// ---- remediated builder (argv array, strtr) ----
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

$userId = '507f1f77bcf86cd799439011';

echo "\n===== BENIGN topic (regression) =====\n";
$t2 = 'recordUpdate.Account.5a1b2c3d';
$argv2 = buildArgv($t2, $userId, $categoriesData);
echo "topicId : $t2\nargv    :\n"; foreach ($argv2 as $i => $a) echo "  [$i] " . var_export($a, true) . "\n";
$pa2 = $argv2; array_shift($pa2);
$p2 = new Process(array_merge(['/usr/bin/printf', '%s\n'], $pa2)); $p2->run();
echo "process stdout:\n" . $p2->getOutput() . "\n";
echo "(scope/id/action passed as clean discrete arguments)\n";
