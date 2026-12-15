-- Fix critical RLS vulnerability: enquiries table
-- Previous policies allowed ANY authenticated user to read/update ALL enquiries.
-- Replacement: restrict to explicitly authorised XELTIS personnel only.

-- Drop the overly-permissive policies
DROP POLICY IF EXISTS "Authenticated users can read enquiries"  ON public.enquiries;
DROP POLICY IF EXISTS "Authenticated users can update enquiry status" ON public.enquiries;

-- Admin-only read
CREATE POLICY "XELTIS admin read enquiries"
  ON public.enquiries FOR SELECT
  USING (auth.uid() IN (
    '8c740b5a-fa86-4fdb-a160-2512f3216a5b',  -- sapiens@worlddisastercenter.org
    'c2551222-c3fc-4352-8bf8-95553d6f936a',  -- michael@worlddisastercenter.org
    'eb4d8d56-cfae-41f5-bdf8-667a161956bd',  -- sapiens@xeltis.com
    'bf8c2426-2e3b-4fe5-90df-b419fe623fd9',  -- sapiens@xeltis.org
    '43683b9f-ade4-49dd-9fca-84fddd84029d'   -- sndatabaye@worlddisastercenter.org
  ));

-- Admin-only update (status management)
CREATE POLICY "XELTIS admin update enquiry status"
  ON public.enquiries FOR UPDATE
  USING (auth.uid() IN (
    '8c740b5a-fa86-4fdb-a160-2512f3216a5b',
    'c2551222-c3fc-4352-8bf8-95553d6f936a',
    'eb4d8d56-cfae-41f5-bdf8-667a161956bd',
    'bf8c2426-2e3b-4fe5-90df-b419fe623fd9',
    '43683b9f-ade4-49dd-9fca-84fddd84029d'
  ));
