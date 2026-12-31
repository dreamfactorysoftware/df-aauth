<?php /* What it wants: the API as a network port, plugged in once approved. */ ?>
<?php if (!empty($resourceName)): ?>
<div class="node">
<svg class="socket" viewBox="0 0 28 22" aria-hidden="true"><path d="M1 1h26v15h-5v3h-4v2h-8v-2H6v-3H1z"/><path class="plug" d="M5 4h18v9h-4v3H9v-3H5z"/></svg>
<div class="node-text">
<p class="does" id="does"><span><?= !empty($statusHeading) ? 'access to' : 'wants access to' ?></span> <?= $e($resourceName) ?></p>
<?php if (!empty($resourceHost) && $resourceHost !== $resourceName): ?><p class="id"><code><?= $e($resourceHost) ?></code></p><?php endif; ?>
<?php if (!empty($scopes)): ?>
<ul class="scopes" aria-labelledby="does">
<?php foreach ($scopes as $s): ?>
<li class="<?= $s['grantable'] ? 'yes' : 'no' ?>" data-aauth-scope="<?= $e($s['scope']) ?>" data-aauth-grantable="<?= $s['grantable'] ? '1' : '0' ?>">
<label><input type="checkbox" name="scopes[]" value="<?= $e($s['scope']) ?>"<?= $s['grantable'] ? ' checked' : ' disabled' ?>>
<span class="scope-text"><span class="d"><?= $e($s['description']) ?></span><?php if ($s['description'] !== $s['scope']): ?><code><?= $e($s['scope']) ?></code><?php endif; ?><?php if (!$s['grantable']): ?><span class="lacks">You don't have this role</span><?php endif; ?></span></label>
</li>
<?php endforeach; ?>
</ul>
<?php endif; ?>
</div>
</div>
<?php endif; ?>
