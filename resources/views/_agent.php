<?php /* Who is asking: tile (our mark only for our own Playground), the name it gives, its verified id, its reason. */ ?>
<div class="node" data-aauth-requester>
<?= $tile($heading, !empty($agentPlayground)) ?>
<div class="node-text">
<?php $agentTag = !empty($statusHeading) ? 'h2' : 'h1'; ?>
<?php if (!empty($agentSub) && ($heading === $agentSub || empty($agentNamed))): ?>
<<?= $agentTag ?> class="agent-name mono" data-aauth-agent="<?= $e($agentSub) ?>"><?= $ident($agentSub) ?></<?= $agentTag ?>>
<?php else: ?>
<<?= $agentTag ?> class="agent-name"><?= $e($heading) ?></<?= $agentTag ?>>
<?php if (!empty($agentSub)): ?><p class="id" data-aauth-agent="<?= $e($agentSub) ?>"><code><?= $ident($agentSub) ?></code></p><?php endif; ?>
<?php endif; ?>
<?php if (!empty($justification)): ?><blockquote class="why"><?= $e($justification) ?></blockquote><?php endif; ?>
</div>
</div>
