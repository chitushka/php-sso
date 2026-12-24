<?php

namespace app\commands;

use app\services\DeliveryOutbox;
use yii\console\Controller;

final class DeliveryController extends Controller
{
    public function actionRun(): int
    {
        $outbox = new DeliveryOutbox();
        for ($i = 0; $i < 25 && $outbox->processOne(); $i++) {
            // Отдельная транзакция на каждую попытку доставки.
        }
        $outbox->report();
        return self::EXIT_CODE_NORMAL;
    }
}
