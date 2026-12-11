-- Fikua Ohvea is an environment of its own, apart from EUDIStack's DEV, STG
-- and PRO (fikua-docs ADR 0022; pki.sh --env ohvea).
alter table dss_user drop constraint dss_user_environment_check;
alter table dss_user add constraint dss_user_environment_check
    check (environment in ('local', 'dev', 'stg', 'pro', 'ohvea'));
