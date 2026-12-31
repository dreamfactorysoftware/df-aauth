<?php $statusHeading = true; ?>
<div role="status">
<h1 class="state" data-aauth-live data-aauth-wait><?= $led('busy') ?>Waiting for the agent</h1>
<div data-aauth-closed hidden>
<h1 class="state"><?= $led('off') ?><span data-aauth-closed-heading>Done</span></h1>
<p class="note" data-aauth-closed-text></p>
</div>
</div>
<div class="request" data-aauth-request>
<?php include __DIR__ . '/_agent.php'; ?>
<?php include __DIR__ . '/_resource.php'; ?>
</div>
