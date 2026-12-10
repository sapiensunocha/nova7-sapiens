-- Certificate verification: public lookup + rename MADINI prefix to XELTIS-LEARN

-- Rename existing cert numbers: MADINI-2026-XXXXXX → XELTIS-LEARN-XXXXXX
UPDATE learning_certificates
SET cert_number = 'XELTIS-LEARN-' || substring(cert_number from '\d+$')
WHERE cert_number LIKE 'MADINI-2026-%';

-- Public SECURITY DEFINER function — returns cert info without exposing user_id
CREATE OR REPLACE FUNCTION verify_certificate(p_cert_number TEXT)
RETURNS TABLE(
  full_name  TEXT,
  issued_at  TIMESTAMPTZ,
  cert_number TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    COALESCE(upe.display_name, u.email) AS full_name,
    lc.issued_at,
    lc.cert_number
  FROM learning_certificates lc
  JOIN auth.users u ON u.id = lc.user_id
  LEFT JOIN user_profiles_extended upe ON upe.id = lc.user_id
  WHERE lc.cert_number = p_cert_number
     OR lc.cert_number = 'MADINI-2026-' || substring(p_cert_number from '\d+$')
  LIMIT 1;
$$;

GRANT EXECUTE ON FUNCTION verify_certificate(TEXT) TO anon, authenticated;
