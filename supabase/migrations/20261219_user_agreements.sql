-- User Data & Confidentiality Agreements
-- Records every acceptance of the Xeltis platform NDA/data agreement

create table if not exists public.user_agreements (
    id              uuid primary key default gen_random_uuid(),
    agreed_at       timestamptz default now(),
    user_email      text not null,
    user_id         uuid,
    agreement_type  text not null default 'platform_nda',
    agreement_version text not null default 'v1.0',
    ip_address      text,
    user_agent      text,
    session_id      text
);

create index if not exists idx_user_agreements_email
    on public.user_agreements (user_email, agreed_at desc);

-- RLS: users can insert their own, service role reads all
alter table public.user_agreements enable row level security;

create policy "user_insert_own"
    on public.user_agreements for insert
    with check (true);

create policy "service_read_all"
    on public.user_agreements for select
    using (current_setting('role', true) = 'service_role');
