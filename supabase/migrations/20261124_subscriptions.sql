-- Nova7 / Xeltis — Subscription & scan-credit tables
-- Migration: 20261124_subscriptions.sql

-- ── user_subscriptions ────────────────────────────────────────────────────────
create table if not exists user_subscriptions (
    id                      uuid        primary key default gen_random_uuid(),
    email                   text        not null,
    stripe_customer_id      text,
    stripe_subscription_id  text,
    plan                    text        not null,  -- 'scout' | 'explorer' | 'junior_miner'
    status                  text        not null default 'active',  -- 'active' | 'canceled' | 'past_due'
    current_period_end      timestamptz,
    created_at              timestamptz default now(),
    updated_at              timestamptz default now()
);

create index if not exists idx_user_subscriptions_email
    on user_subscriptions(email);

create index if not exists idx_user_subscriptions_stripe_subscription_id
    on user_subscriptions(stripe_subscription_id);

-- ── scan_credits ──────────────────────────────────────────────────────────────
-- Tracks individual pay-per-use charges (one-time purchases)
create table if not exists scan_credits (
    id                       uuid        primary key default gen_random_uuid(),
    email                    text        not null,
    scan_type                text        not null,  -- 'basic' | 'ni43101' | 'jorc' | 'dual'
                                                    -- | 'polygon_small' | 'polygon_medium' | 'polygon_large'
    stripe_payment_intent_id text,
    used_at                  timestamptz default now()
);

create index if not exists idx_scan_credits_email
    on scan_credits(email);
