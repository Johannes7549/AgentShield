-- Email invitations and forced password changes.
--
-- An invitation stores only the SHA-256 of a 32-byte token that was emailed
-- once. The invited user's password hash is a hash of random bytes nobody
-- holds, so the account cannot sign in until the invitation is accepted.
-- must_change_password marks an account that signed in with a password
-- someone else chose. Such a session may only change the password.

ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN users.must_change_password IS
  'True after an administrator issued a temporary password. Cleared by the user''s own password change.';

CREATE TABLE IF NOT EXISTS member_invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE RESTRICT,
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
  token_hash bytea NOT NULL UNIQUE,
  created_by uuid REFERENCES users (id) ON DELETE RESTRICT,
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT member_invitations_membership_fk
    FOREIGN KEY (organization_id, user_id)
    REFERENCES memberships (organization_id, user_id) ON DELETE RESTRICT,
  CONSTRAINT member_invitations_token_hash_ck CHECK (octet_length(token_hash) = 32),
  CONSTRAINT member_invitations_expiry_ck CHECK (expires_at > created_at),
  CONSTRAINT member_invitations_closed_ck CHECK (accepted_at IS NULL OR revoked_at IS NULL)
);

CREATE INDEX IF NOT EXISTS member_invitations_user_idx ON member_invitations (organization_id, user_id);

COMMENT ON TABLE member_invitations IS
  'Single-use invitations. Only the SHA-256 of the emailed token is stored.';

ALTER TABLE member_invitations ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS member_invitations_org ON member_invitations;
CREATE POLICY member_invitations_org ON member_invitations
  USING (organization_id = agentshield_current_organization())
  WITH CHECK (organization_id = agentshield_current_organization());

GRANT SELECT, INSERT, UPDATE ON member_invitations TO agentshield_app;

-- The guard needs must_change_password. The return type changes, so the
-- function is dropped and created again.
DROP FUNCTION IF EXISTS agentshield_resolve_session(bytea);
CREATE FUNCTION agentshield_resolve_session(p_token_hash bytea)
RETURNS TABLE (
  user_id uuid,
  organization_id uuid,
  role text,
  must_change_password boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN QUERY
  SELECT s.user_id, s.organization_id, m.role::text, u.must_change_password
  FROM user_sessions s
  JOIN memberships m ON m.user_id = s.user_id AND m.organization_id = s.organization_id
  JOIN users u ON u.id = s.user_id
  WHERE s.token_hash = p_token_hash
    AND s.revoked_at IS NULL
    AND s.expires_at > now()
    AND u.status = 'active';
END;
$$;

REVOKE ALL ON FUNCTION agentshield_resolve_session(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agentshield_resolve_session(bytea) TO agentshield_app;

-- Accepting an invitation happens before the caller has a session, so the
-- organization is not known yet. This returns only an open invitation.
CREATE OR REPLACE FUNCTION agentshield_open_invitation(p_token_hash bytea)
RETURNS TABLE (
  invitation_id uuid,
  organization_id uuid,
  user_id uuid,
  email text,
  display_name text,
  organization_name text,
  expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN QUERY
  SELECT i.id, i.organization_id, i.user_id, u.email::text, u.display_name, o.name, i.expires_at
  FROM member_invitations i
  JOIN users u ON u.id = i.user_id
  JOIN organizations o ON o.id = i.organization_id AND o.status = 'active'
  WHERE i.token_hash = p_token_hash
    AND i.accepted_at IS NULL
    AND i.revoked_at IS NULL
    AND i.expires_at > now()
    AND u.status = 'active';
END;
$$;

REVOKE ALL ON FUNCTION agentshield_open_invitation(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION agentshield_open_invitation(bytea) TO agentshield_app;

INSERT INTO schema_migrations (version) VALUES ('0005_invitations')
ON CONFLICT (version) DO NOTHING;
