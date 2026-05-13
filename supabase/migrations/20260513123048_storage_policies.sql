-- user-avatars policies
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Avatar public read' AND tablename='objects') THEN
    CREATE POLICY "Avatar public read" ON storage.objects FOR SELECT USING (bucket_id = 'user-avatars');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Avatar authenticated upload' AND tablename='objects') THEN
    CREATE POLICY "Avatar authenticated upload" ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'user-avatars');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Avatar owner update' AND tablename='objects') THEN
    CREATE POLICY "Avatar owner update" ON storage.objects FOR UPDATE TO authenticated USING (bucket_id = 'user-avatars' AND auth.uid()::text = (storage.foldername(name))[1]);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Avatar owner delete' AND tablename='objects') THEN
    CREATE POLICY "Avatar owner delete" ON storage.objects FOR DELETE TO authenticated USING (bucket_id = 'user-avatars' AND auth.uid()::text = (storage.foldername(name))[1]);
  END IF;

  -- marketplace-images policies
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Market images public read' AND tablename='objects') THEN
    CREATE POLICY "Market images public read" ON storage.objects FOR SELECT USING (bucket_id = 'marketplace-images');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Market images upload' AND tablename='objects') THEN
    CREATE POLICY "Market images upload" ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'marketplace-images');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Market images update' AND tablename='objects') THEN
    CREATE POLICY "Market images update" ON storage.objects FOR UPDATE TO authenticated USING (bucket_id = 'marketplace-images' AND auth.uid()::text = (storage.foldername(name))[1]);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Market images delete' AND tablename='objects') THEN
    CREATE POLICY "Market images delete" ON storage.objects FOR DELETE TO authenticated USING (bucket_id = 'marketplace-images' AND auth.uid()::text = (storage.foldername(name))[1]);
  END IF;

  -- verification-docs policies
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Verif owner read' AND tablename='objects') THEN
    CREATE POLICY "Verif owner read" ON storage.objects FOR SELECT TO authenticated USING (bucket_id = 'verification-docs' AND auth.uid()::text = (storage.foldername(name))[1]);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Verif upload' AND tablename='objects') THEN
    CREATE POLICY "Verif upload" ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'verification-docs');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname='Verif owner delete' AND tablename='objects') THEN
    CREATE POLICY "Verif owner delete" ON storage.objects FOR DELETE TO authenticated USING (bucket_id = 'verification-docs' AND auth.uid()::text = (storage.foldername(name))[1]);
  END IF;
END $$;
