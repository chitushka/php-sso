<?php

use yii\db\Migration;

class m261224_000016_delivery extends Migration
{
    public function safeUp()
    {
        $this->db->pdo->exec(<<<'SQL'
CREATE TABLE delivery_outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('mail', 'logout')),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_hash text,
    token_hash text,
    payload text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease uuid,
    attempts integer NOT NULL DEFAULT 0,
    outcome text CHECK (outcome IN ('delivered', 'cancelled', 'failed'))
);
CREATE INDEX delivery_ready ON delivery_outbox(available_at) WHERE outcome IS NULL;
CREATE INDEX delivery_account ON delivery_outbox(user_id, created_at);
CREATE INDEX delivery_recipient ON delivery_outbox(recipient_hash, created_at);
SQL
        );
    }

    public function safeDown()
    {
        $this->dropTable('delivery_outbox');
    }
}
