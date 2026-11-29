-- Tracks each scan run per user for free-tier quota enforcement.
-- Subscription users are exempt (checked via user_subscriptions).
create table if not exists scan_quota (
    id         uuid        primary key default gen_random_uuid(),
    email      text        not null,
    scanned_at timestamptz not null default now()
);

create index if not exists idx_scan_quota_email_at on scan_quota(email, scanned_at desc);
