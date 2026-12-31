<?php $statusHeading = true; ?>
<h1 class="state"><?= $led($approved ? 'ok' : 'bad') ?><?= $approved ? 'Approved' : 'Denied' ?></h1>
<div class="request<?= $approved ? ' approved' : '' ?>">
<?php include __DIR__ . '/_agent.php'; ?>
<?php include __DIR__ . '/_resource.php'; ?>
</div>
