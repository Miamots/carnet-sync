-- Carnet nature : UN lien de consentement pour tout un groupe (v29)
-- À coller dans Supabase → SQL Editor → New query → Run. Une seule fois.
-- Comme pour les liens personnels, le serveur ne garde que du contenu chiffré :
-- la clé est dans le lien envoyé aux parents, jamais sur le serveur.

create table if not exists public.consent_links (
  token text primary key,
  space_id uuid not null references public.spaces(id) on delete cascade,
  meta text not null,            -- nom du groupe, description du projet, autorisations (chiffrés)
  meta_iv text not null,
  created_by uuid not null default auth.uid() references auth.users(id),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '90 days',
  closed_at timestamptz
);

create table if not exists public.consent_link_responses (
  id bigserial primary key,
  token text not null references public.consent_links(token) on delete cascade,
  space_id uuid not null references public.spaces(id) on delete cascade,
  payload text not null,         -- réponses du parent (chiffrées)
  payload_iv text not null,
  created_at timestamptz not null default now()
);

alter table public.consent_links enable row level security;
alter table public.consent_link_responses enable row level security;

drop policy if exists link_read on public.consent_links;
create policy link_read on public.consent_links for select to authenticated using (public.is_member(space_id));
drop policy if exists link_create on public.consent_links;
create policy link_create on public.consent_links for insert to authenticated with check (public.is_member(space_id) and created_by = auth.uid());
drop policy if exists link_update on public.consent_links;
create policy link_update on public.consent_links for update to authenticated using (public.is_member(space_id)) with check (public.is_member(space_id));
drop policy if exists link_delete on public.consent_links;
create policy link_delete on public.consent_links for delete to authenticated using (public.is_member(space_id));

drop policy if exists lresp_read on public.consent_link_responses;
create policy lresp_read on public.consent_link_responses for select to authenticated using (public.is_member(space_id));
drop policy if exists lresp_delete on public.consent_link_responses;
create policy lresp_delete on public.consent_link_responses for delete to authenticated using (public.is_member(space_id));

revoke all on public.consent_links from anon;
revoke all on public.consent_link_responses from anon;
grant select, insert, update, delete on public.consent_links to authenticated;
grant select, delete on public.consent_link_responses to authenticated;

-- Le parent (sans compte) peut seulement lire le lien et y répondre (plusieurs fois : un formulaire par enfant).
create or replace function public.get_consent_link(t text) returns json
language sql stable security definer set search_path = public as $$
  select json_build_object('meta', meta, 'iv', meta_iv, 'closed', closed_at is not null, 'expired', expires_at < now())
  from public.consent_links where token = t;
$$;

create or replace function public.submit_consent_link(t text, d text, i text) returns boolean
language plpgsql security definer set search_path = public as $$
declare s uuid;
begin
  if length(d) > 3000000 then raise exception 'Trop volumineux'; end if;
  select space_id into s from public.consent_links where token = t and closed_at is null and expires_at > now();
  if s is null then return false; end if;
  if (select count(*) from public.consent_link_responses where token = t) >= 200 then raise exception 'Trop de réponses'; end if;
  insert into public.consent_link_responses(token, space_id, payload, payload_iv) values (t, s, d, i);
  return true;
end $$;

revoke all on function public.get_consent_link(text) from public;
revoke all on function public.submit_consent_link(text, text, text) from public;
grant execute on function public.get_consent_link(text) to anon, authenticated;
grant execute on function public.submit_consent_link(text, text, text) to anon, authenticated;
