<?php include __DIR__ . '/_error.php'; ?>
<form method="post" action="/aauth/interact">
<input type="hidden" name="_token" value="<?= $e($csrf) ?>">
<input type="hidden" name="pid" value="<?= $e($pid) ?>">
<input type="hidden" name="scopes_shown" value="1">
<div class="request">
<?php include __DIR__ . '/_agent.php'; ?>
<?php include __DIR__ . '/_resource.php'; ?>
<?php if (!empty($userName)) include __DIR__ . '/_person.php'; ?>
</div>
<div class="footer">
<?php if ($anyGrantable): ?><label class="check"><input type="checkbox" name="always" value="1">Always allow</label><?php endif; ?>
<div class="actions">
<button<?= $anyGrantable ? '' : ' class="primary"' ?> type="submit" name="decision" value="deny">Deny</button>
<button<?= $anyGrantable ? ' class="primary"' : '' ?> type="submit" name="decision" value="allow"<?= $anyGrantable ? '' : ' disabled' ?>>Allow</button>
</div>
</div>
</form>
