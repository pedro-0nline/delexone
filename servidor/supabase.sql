-- Permissoes do painel DelexOne no Supabase.
-- Rode uma vez em: Supabase > SQL Editor > New query > cole tudo > Run.
--
-- O painel faz login por e-mail/senha (Supabase Auth) e depois chama
-- rpc/atd_tem(p_tab => 'acesso_remoto') com o token do usuario. So entra
-- quem tiver uma linha nesta tabela com a aba pedida.

create table if not exists public.permissoes (
  user_id  uuid not null references auth.users (id) on delete cascade,
  aba      text not null,
  criado_em timestamptz not null default now(),
  primary key (user_id, aba)
);

-- Ninguem le nem grava a tabela pela API: so a funcao abaixo consulta.
alter table public.permissoes enable row level security;
revoke all on public.permissoes from anon, authenticated;

-- true se o usuario logado tem a permissao p_tab.
create or replace function public.atd_tem(p_tab text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.permissoes
    where user_id = auth.uid() and aba = p_tab
  );
$$;

revoke all on function public.atd_tem(text) from public, anon;
grant execute on function public.atd_tem(text) to authenticated;

-- ---------------------------------------------------------------------------
-- Para liberar alguem (crie o usuario antes em Authentication > Users):
--
--   insert into public.permissoes (user_id, aba)
--   select id, 'acesso_remoto' from auth.users where email = 'voce@exemplo.com'
--   on conflict do nothing;
--
-- Para tirar o acesso:
--
--   delete from public.permissoes
--   where aba = 'acesso_remoto'
--     and user_id = (select id from auth.users where email = 'voce@exemplo.com');
