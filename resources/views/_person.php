<?php /* On whose behalf. */ ?>
<div class="node" data-aauth-user>
<?= $avatar($userName) ?>
<div class="node-text who">
<div><p class="does"><span>as</span> <?= $ident($userName) ?></p><?php if (($userEmail ?? '') !== $userName): ?><p class="id"><?= $ident($userEmail ?? '') ?></p><?php endif; ?></div>
<button class="link" type="submit" name="decision" value="switch" formnovalidate>Not you?</button>
</div>
</div>
