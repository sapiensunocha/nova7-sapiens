-- Add cover image URL to courses and paths
ALTER TABLE learning_courses ADD COLUMN IF NOT EXISTS cover_url TEXT;
ALTER TABLE learning_paths   ADD COLUMN IF NOT EXISTS cover_url TEXT;
