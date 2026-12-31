<?php include __DIR__ . '/_error.php'; ?>
<form method="post" action="/aauth/interact">
<input type="hidden" name="_token" value="<?= $e($csrf) ?>">
<input type="hidden" name="pid" value="<?= $e($pid) ?>">
<div class="request">
<?php include __DIR__ . '/_agent.php'; ?>
<?php include __DIR__ . '/_resource.php'; ?>
<?php include __DIR__ . '/_person.php'; ?>
</div>
<div class="footer">
<div class="actions">
<button type="submit" name="decision" value="deny">Deny</button>
<button class="primary" type="submit" name="decision" value="allow"><?= !empty($userFirst) ? 'Continue as ' . $e($userFirst) : 'Continue' ?></button>
</div>
</div>
</form>
