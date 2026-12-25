<?php include __DIR__ . '/_error.php'; ?>
<div data-aauth-sso-error hidden>
<h1>Not signed in</h1>
<p class="error" role="alert"><?= $led('bad') ?>Single sign-on did not complete. Go back to the agent's code and try again.</p>
</div>
<form method="post" action="<?= $e($ssoPath) ?>" data-aauth-sso>
<input type="hidden" name="_token" value="<?= $e($csrf) ?>">
<input type="hidden" name="state" value="">
<input type="hidden" name="session_token" value="">
<h1 class="state" data-aauth-wait role="status"><?= $led('busy') ?>Signing you in</h1>
<noscript><p class="muted">Turn on JavaScript to finish signing in.</p></noscript>
</form>
