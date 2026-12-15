-- Enquiries table: captures demo requests and contact form submissions
-- Submissions come from DemoPage.jsx (primary) with mailto fallback
create table if not exists public.enquiries (
  id              uuid primary key default gen_random_uuid(),
  created_at      timestamptz not null default now(),
  name            text not null,
  organisation    text,
  role            text,
  email           text not null,
  country         text,
  audience_type   text,          -- individual | company | government | research
  interests       text[],        -- array of selected interest topics
  message         text,
  source          text default 'demo-page',  -- page/channel origin
  status          text default 'new'         -- new | reviewed | responded | closed
);

-- Only authenticated users (staff) can read enquiries; public can insert
alter table public.enquiries enable row level security;

create policy "Anyone can submit an enquiry"
  on public.enquiries for insert
  with check (true);

create policy "Authenticated users can read enquiries"
  on public.enquiries for select
  using (auth.role() = 'authenticated');

create policy "Authenticated users can update enquiry status"
  on public.enquiries for update
  using (auth.role() = 'authenticated');
