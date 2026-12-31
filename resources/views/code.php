<?php if (($status ?? 200) === 404): ?>
<h1 class="state" role="alert" data-aauth-error><?= $led('bad') ?><?= $e($error) ?></h1>
<?php else: ?>
<h1>Enter the agent's code</h1>
<?php include __DIR__ . '/_error.php'; ?>
<form class="fields" method="post" action="/aauth/interact" autocomplete="off">
<input type="hidden" name="_token" value="<?= $e($csrf) ?>">
<input class="code-input" type="text" name="code" placeholder="XXXX-XXXX" maxlength="12" value="<?= $e($value ?? '') ?>" autofocus required aria-label="Code" spellcheck="false" autocapitalize="characters">
<button class="primary full" type="submit">Continue</button>
</form>
<?php endif; ?>
