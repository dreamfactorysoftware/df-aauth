<h1>Agent access</h1>
<?php include __DIR__ . '/_error.php'; ?>
<form method="post" action="/aauth/grants" class="signed">
<input type="hidden" name="_token" value="<?= $e($csrf) ?>">
<?= $avatar($userName) ?>
<div class="who"><div><p class="does"><?= $ident($userName) ?></p><?php if ($userEmail !== $userName): ?><p class="id"><?= $ident($userEmail) ?></p><?php endif; ?></div>
<button class="link" type="submit" name="decision" value="signout">Sign out</button></div>
</form>
<?php if (!$grants): ?>
<p class="empty">No agent has access without asking you.</p>
<?php else: ?>
<ul class="grant-list">
<?php foreach ($grants as $g): ?>
<li data-aauth-grant="<?= $e($g['id']) ?>">
<?= $tile($g['agent_name'] ?: $g['agent_sub'], !empty($g['playground'])) ?>
<div class="grant-main">
<h2 class="agent-name<?= $g['agent_name'] ? '' : ' mono' ?>"><?= $g['agent_name'] ? $e($g['agent_name']) : $ident($g['agent_sub']) ?></h2>
<?php if ($g['agent_name']): ?><p class="id"><code><?= $ident($g['agent_sub']) ?></code></p><?php endif; ?>
<p class="does"><span>access to</span> <?= $e($g['resource_name'] ?: $g['resource_host']) ?></p>
<p class="granted"><?php foreach ($g['scopes'] as $s): ?><code class="chip"><?= $e($s) ?></code> <?php endforeach; ?></p>
</div>
<form method="post" action="/aauth/grants"><input type="hidden" name="_token" value="<?= $e($csrf) ?>"><input type="hidden" name="grant_id" value="<?= $e($g['id']) ?>"><button type="submit" name="decision" value="revoke" aria-label="Revoke <?= $e($g['agent_name'] ?: $g['agent_sub']) ?>">Revoke</button></form>
</li>
<?php endforeach; ?>
</ul>
<?php endif; ?>
