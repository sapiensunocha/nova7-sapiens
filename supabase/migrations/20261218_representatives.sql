-- Representatives: applications, approval flow, appointment letters
-- Status flow: pending → under_review → approved / rejected

create table if not exists public.representatives (
    id              uuid primary key default gen_random_uuid(),
    created_at      timestamptz default now(),
    updated_at      timestamptz default now(),

    -- Status flow
    status          text not null default 'pending'
                    check (status in ('pending','under_review','approved','rejected')),
    ref_number      text unique,  -- XEL-REP-YYYY-NNN, set on approval
    rejection_reason text,

    -- Legal identity
    full_legal_name text not null,
    date_of_birth   date not null,
    nationality     text not null,
    passport_number text not null,
    passport_country text not null,
    id_number       text,

    -- Contact
    email           text not null,
    phone           text not null,
    whatsapp        text,
    address_line1   text not null,
    address_line2   text,
    city            text not null,
    country         text not null,
    postal_code     text,

    -- Professional profile
    languages       text[] not null default '{}',
    regions         text[] not null default '{}',
    industries      text[] not null default '{}',
    linkedin_url    text,
    current_employer text,
    years_experience int,

    -- Sales capacity
    customer_types  text[] not null default '{}',
    monthly_estimate int,  -- estimated customers per month

    -- System understanding
    system_understanding text not null,  -- free text: what does Xeltis do?
    value_proposition text,

    -- CV
    cv_url          text,

    -- References (2 required)
    ref1_name       text not null,
    ref1_title      text not null,
    ref1_company    text not null,
    ref1_email      text not null,
    ref1_phone      text not null,
    ref1_relationship text not null,

    ref2_name       text not null,
    ref2_title      text not null,
    ref2_company    text not null,
    ref2_email      text not null,
    ref2_phone      text not null,
    ref2_relationship text not null,

    -- Emergency contact
    emergency_name  text not null,
    emergency_relationship text not null,
    emergency_phone text not null,
    emergency_email text,

    -- Declarations (all must be true to submit)
    decl_no_criminal    boolean not null default false,
    decl_no_fraud       boolean not null default false,
    decl_no_corruption  boolean not null default false,
    decl_no_conflict    boolean not null default false,
    decl_support_policy boolean not null default false,  -- no support unless existing contract
    decl_data_consent   boolean not null default false,

    -- Meta
    ip_address      text,
    user_agent      text,
    approved_by     text,
    approved_at     timestamptz,
    letter_url      text  -- storage URL for generated appointment letter
);

-- Auto-update updated_at
create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin
    new.updated_at = now();
    return new;
end;
$$;

drop trigger if exists representatives_updated_at on public.representatives;
create trigger representatives_updated_at
    before update on public.representatives
    for each row execute function public.set_updated_at();

-- Sequence for ref numbers per year
create sequence if not exists public.rep_ref_seq start 1;

-- Generate ref number: XEL-REP-YYYY-NNN
create or replace function public.generate_rep_ref()
returns text language plpgsql as $$
declare
    year_str text := to_char(now(), 'YYYY');
    seq_val  int  := nextval('public.rep_ref_seq');
begin
    return 'XEL-REP-' || year_str || '-' || lpad(seq_val::text, 3, '0');
end;
$$;

-- RLS: public can insert (apply), only service role / admin can read all
alter table public.representatives enable row level security;

-- Applicants can read their own record by email
create policy "applicant_read_own"
    on public.representatives for select
    using (email = current_setting('request.jwt.claims', true)::json->>'email'
           or current_setting('role', true) = 'service_role');

-- Anyone can insert (public application)
create policy "public_insert"
    on public.representatives for insert
    with check (true);

-- Only service role can update (admin approval/rejection via backend)
create policy "service_role_update"
    on public.representatives for update
    using (current_setting('role', true) = 'service_role');

-- Storage bucket for CVs (run once; idempotent)
insert into storage.buckets (id, name, public)
values ('representative-cvs', 'representative-cvs', false)
on conflict (id) do nothing;

-- Allow authenticated uploads to cv bucket
create policy "authenticated_cv_upload"
    on storage.objects for insert
    to anon, authenticated
    with check (bucket_id = 'representative-cvs');

-- Allow service role to read CVs
create policy "service_read_cvs"
    on storage.objects for select
    to service_role
    using (bucket_id = 'representative-cvs');
