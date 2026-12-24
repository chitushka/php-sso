<?php

use yii\db\Migration;

class m261224_000017_sessions extends Migration
{
    public function safeUp()
    {
        $this->db->pdo->exec(<<<'SQL'
ALTER TABLE sessions ADD last_seen_at timestamptz;
UPDATE sessions SET last_seen_at = created_at;
ALTER TABLE sessions ALTER COLUMN last_seen_at SET DEFAULT clock_timestamp(), ALTER COLUMN last_seen_at SET NOT NULL;
ALTER TABLE oauth_authorization_codes ADD session_id uuid;
ALTER TABLE refresh_tokens ADD session_id uuid, ADD family_expires_at timestamptz;
UPDATE refresh_tokens SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
DELETE FROM oauth_authorization_codes WHERE used_at IS NULL;
CREATE INDEX refresh_session ON refresh_tokens(session_id);
CREATE INDEX code_session ON oauth_authorization_codes(session_id);
SQL
        );
    }

    public function safeDown()
    {
        $this->db->pdo->exec(<<<'SQL'
ALTER TABLE refresh_tokens DROP session_id, DROP family_expires_at;
ALTER TABLE oauth_authorization_codes DROP session_id;
ALTER TABLE sessions DROP last_seen_at;
SQL
        );
    }
}
