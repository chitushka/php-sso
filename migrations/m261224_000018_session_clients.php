<?php

use yii\db\Migration;

class m261224_000018_session_clients extends Migration
{
    public function safeUp()
    {
        $this->db->pdo->exec(<<<'SQL'
CREATE TABLE session_clients (
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    PRIMARY KEY (session_id, client_id)
);
INSERT INTO session_clients(session_id, client_id)
SELECT DISTINCT s.id, r.client_id FROM refresh_tokens r
JOIN sessions s ON s.id = r.session_id
JOIN oauth_clients c ON c.client_id = r.client_id
WHERE s.revoked_at IS NULL;
SQL
        );
    }

    public function safeDown()
    {
        $this->dropTable('session_clients');
    }
}
