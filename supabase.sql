-- 지역별 미팅 업체 현황판 (원주 이석현 지점): Supabase 스키마 + 권한(RLS)
-- Supabase 대시보드 > SQL Editor 에 전체를 붙여넣고 Run.

-- ── 테이블 접근 권한: 로그인 사용자만 (비로그인 anon은 접근 불가) ──
grant usage on schema public to authenticated;
alter default privileges in schema public grant select, insert, update, delete on tables to authenticated;
alter default privileges in schema public grant execute on functions to authenticated;

-- ── 계정 프로필 (총괄 master / 지점장 manager / 팀장 agent) ──
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null,
  role text not null default 'agent' check (role in ('master','manager','agent')),
  created_at timestamptz not null default now()
);

create or replace function public.is_master()
returns boolean language sql stable security definer set search_path = public as
$$ select exists (select 1 from profiles where id = auth.uid() and role = 'master') $$;

-- 관리자(총괄+지점장) 여부
create or replace function public.is_mgr()
returns boolean language sql stable security definer set search_path = public as
$$ select exists (select 1 from profiles where id = auth.uid() and role in ('master','manager')) $$;

alter table public.profiles enable row level security;
create policy "profiles_select" on public.profiles for select to authenticated using (true);
create policy "profiles_update_master" on public.profiles for update to authenticated using (public.is_master());

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, name)
  values (new.id, coalesce(new.raw_user_meta_data->>'name', split_part(new.email, '@', 1)));
  return new;
end $$;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ── 업체 ──────────────────────────────────────────────
-- status '재고' = 아직 배분 안 된 디비 풀(팀장에게 안 보임)
create table public.businesses (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  industry text not null default '',          -- 업종
  owner_name text not null default '',
  biz_no text not null default '',
  phone text not null default '',
  addr text not null default '',
  province text not null default '기타',       -- 강원/경기/충북/...
  city text not null default '미분류',          -- 원주/춘천/이천/...
  lat double precision,
  lng double precision,
  status text not null default '재고'
    check (status in ('재고','배분됨','연락중','미팅예정','미팅완료','계약','보류','탈락')),
  assigned_to uuid references public.profiles(id) on delete set null,
  assigned_by uuid references public.profiles(id),  -- 배분 주체 (본인 신청이면 본인)
  assigned_at timestamptz,
  status_changed_at timestamptz,                    -- 상태가 마지막으로 바뀐 시각 (진행 건 보드용)
  next_action_date date,                      -- 미팅/다음 액션 예정일 (캘린더 표시)
  memo text not null default '',              -- 담당자 메모 (대표 성향, 위치 등)
  created_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now()
);
create index businesses_city_idx on public.businesses (city, status);
create index businesses_assigned_idx on public.businesses (assigned_to);

alter table public.businesses enable row level security;
-- 조회: 총괄은 전체(재고 포함), 지점장은 배분된 것만(재고 내용은 못 봄), 팀장은 본인 배분분만
create policy "biz_select" on public.businesses for select to authenticated
  using (public.is_master()
         or assigned_to = auth.uid()
         or (public.is_mgr() and status <> '재고'));
-- 등록(업로드): 총괄만 — 디비 풀은 총괄의 자산
create policy "biz_insert" on public.businesses for insert to authenticated
  with check (public.is_master());
-- 직접 수정/삭제: 총괄만 (상태·메모 변경은 아래 RPC로)
create policy "biz_update_master" on public.businesses for update to authenticated using (public.is_master());
create policy "biz_delete_master" on public.businesses for delete to authenticated using (public.is_master());

-- ── 방문 기록 ────────────────────────────────────────
create table public.visits (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  no int not null,
  visit_date date not null default current_date,
  note text not null default '',
  created_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now()
);
alter table public.visits enable row level security;
create policy "visit_select" on public.visits for select to authenticated
  using (exists (select 1 from public.businesses b where b.id = business_id));
create policy "visit_insert" on public.visits for insert to authenticated
  with check (created_by = auth.uid()
              and exists (select 1 from public.businesses b where b.id = business_id));
create policy "visit_update" on public.visits for update to authenticated
  using (public.is_master() or created_by = auth.uid());
create policy "visit_delete" on public.visits for delete to authenticated
  using (public.is_master() or created_by = auth.uid());

-- ── 댓글 (팀 피드백, 누구나 작성·삭제는 총괄만) ──────
create table public.comments (
  id uuid primary key default gen_random_uuid(),
  business_id uuid not null references public.businesses(id) on delete cascade,
  text text not null,
  created_by uuid not null default auth.uid() references public.profiles(id),
  created_at timestamptz not null default now()
);
alter table public.comments enable row level security;
create policy "comment_select" on public.comments for select to authenticated
  using (exists (select 1 from public.businesses b where b.id = business_id));
create policy "comment_insert" on public.comments for insert to authenticated
  with check (created_by = auth.uid()
              and exists (select 1 from public.businesses b where b.id = business_id));
create policy "comment_delete_master" on public.comments for delete to authenticated
  using (public.is_master());

-- ── RPC: 지역별 재고 수량 (총괄 전용 — 숫자도 총괄만) ──
create or replace function public.pool_stock()
returns table(province text, city text, cnt bigint)
language sql stable security definer set search_path = public as
$$ select b.province, b.city, count(*)
   from businesses b
   where public.is_master() and b.status = '재고' and b.assigned_to is null
   group by b.province, b.city
   order by count(*) desc $$;

-- ── RPC: 배분 가능한 지역 목록 (숫자 없이 지역명만, 지점장·총괄 전용) ──
create or replace function public.pool_regions()
returns table(province text, city text)
language sql stable security definer set search_path = public as
$$ select distinct b.province, b.city
   from businesses b
   where public.is_mgr() and b.status = '재고' and b.assigned_to is null
   order by b.province, b.city $$;

-- ── 오늘(KST) 해당 사용자가 받은 디비 수 (신청+배분 합산) ──
create or replace function public.received_today(uid uuid)
returns int language sql stable security definer set search_path = public as
$$ select count(*)::int from businesses
   where assigned_to = uid
     and (assigned_at at time zone 'Asia/Seoul')::date = (now() at time zone 'Asia/Seoul')::date $$;

-- ── RPC: 본인 디비 신청 — 현재는 지점장·총괄 전용으로 잠금 (팀장 셀프 신청 비활성) ──
create or replace function public.request_db(target_city text)
returns int language plpgsql security definer set search_path = public as $$
declare quota int; n int;
begin
  if not public.is_mgr() then raise exception '디비 배분은 지점장이 합니다'; end if;
  quota := 5 - public.received_today(auth.uid());
  if quota <= 0 then raise exception '오늘 받을 수 있는 디비(5개)를 모두 받았습니다. 내일 다시 신청해 주세요.'; end if;
  with picked as (
    select id from businesses
    where status = '재고' and assigned_to is null and city = target_city
    order by created_at
    limit least(quota, 5)
    for update skip locked
  )
  update businesses b
     set assigned_to = auth.uid(), assigned_by = auth.uid(),
         status = '배분됨', assigned_at = now()
    from picked where b.id = picked.id;
  get diagnostics n = row_count;
  if n = 0 then raise exception '해당 지역에 재고가 없습니다. 관리자(총괄)에게 문의해 주세요.'; end if;
  return n;
end $$;

-- ── RPC: 디비 풀에서 자동 배분 (지점장이 지역·개수 선택) ──
create or replace function public.assign_from_pool(target_agent uuid, target_city text, cnt int)
returns int language plpgsql security definer set search_path = public as $$
declare n int; quota int; blocked text;
begin
  if not public.is_mgr() then raise exception '권한이 없습니다'; end if;
  if cnt < 1 or cnt > 50 then raise exception '배분 개수는 1~50개입니다'; end if;
  quota := 5 - public.received_today(target_agent);  -- 받는 사람도 하루 5개 한도
  if quota <= 0 then raise exception '해당 팀원은 오늘 이미 5개를 받았습니다'; end if;
  blocked := public.can_receive(target_agent);
  if blocked is not null then raise exception '%', blocked; end if;
  with picked as (
    select id from businesses
    where status = '재고' and assigned_to is null and city = target_city
    order by created_at
    limit least(cnt, quota)
    for update skip locked
  )
  update businesses b
     set assigned_to = target_agent, assigned_by = auth.uid(),
         status = '배분됨', assigned_at = now()
    from picked where b.id = picked.id;
  get diagnostics n = row_count;
  return n;
end $$;

-- ── 공유 캘린더 개인 일정 (전원 열람, 작성은 본인) ──
create table public.events (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  event_date date not null,
  text text not null,
  created_at timestamptz not null default now()
);
alter table public.events enable row level security;
create policy "ev_select" on public.events for select to authenticated using (true);
create policy "ev_insert" on public.events for insert to authenticated with check (user_id = auth.uid());
create policy "ev_update" on public.events for update to authenticated using (user_id = auth.uid() or public.is_master());
create policy "ev_delete" on public.events for delete to authenticated using (user_id = auth.uid() or public.is_master());

-- ── 아침·저녁 보고 (팀장 필수, 평일) ──
create table public.reports (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  report_date date not null,
  type text not null check (type in ('morning','evening')),
  no_visit boolean not null default false,
  text text not null default '',
  created_at timestamptz not null default now(),
  unique (user_id, report_date, type)
);
alter table public.reports enable row level security;
create policy "rp_select" on public.reports for select to authenticated using (true);
create policy "rp_insert" on public.reports for insert to authenticated with check (user_id = auth.uid());
create policy "rp_delete_master" on public.reports for delete to authenticated using (public.is_master());

-- ── 배정 가능 여부 판정 (방치 15개 + 팀장 보고 의무) ──
create or replace function public.can_receive(target uuid)
returns text language plpgsql stable security definer set search_path = public as $$
declare role_ text; today date := (now() at time zone 'Asia/Seoul')::date; prev date;
begin
  if (select count(*) from businesses
       where assigned_to = target and status = '배분됨'
         and assigned_at < now() - interval '3 days') >= 15 then
    return '방치 업체가 15개 이상입니다. 정리(연락/탈락) 후 배정할 수 있습니다';
  end if;
  select role into role_ from profiles where id = target;
  if role_ = 'agent' and extract(isodow from today) < 6 then
    if not exists (select 1 from reports where user_id = target and report_date = today and type = 'morning') then
      return '오늘 아침 보고 미제출 — 보고 후 배정할 수 있습니다';
    end if;
    prev := today - case when extract(isodow from today) = 1 then 3 else 1 end;  -- 월요일이면 금요일
    if exists (select 1 from profiles p where p.id = target
                and (p.created_at at time zone 'Asia/Seoul')::date <= prev)
       and not exists (select 1 from reports where user_id = target and report_date = prev and type = 'evening') then
      return '어제 저녁 보고 미제출 — 보고 후 배정할 수 있습니다';
    end if;
  end if;
  return null;
end $$;

-- ── RPC: 담당자 변경 (지점장·총괄이 배분된 업체를 다른 사람/본인에게 이동) ──
create or replace function public.reassign_biz(biz_id uuid, target_agent uuid)
returns void language plpgsql security definer set search_path = public as $$
declare quota int; blocked text;
begin
  if not public.is_mgr() then raise exception '권한이 없습니다'; end if;
  if not exists (select 1 from businesses where id = biz_id and status <> '재고') then
    raise exception '배분된 업체가 아닙니다';
  end if;
  if exists (select 1 from businesses where id = biz_id and assigned_to = target_agent) then
    return;  -- 이미 그 사람 담당
  end if;
  quota := 5 - public.received_today(target_agent);
  if quota <= 0 then raise exception '받는 분이 오늘 이미 5개를 받았습니다. 내일 옮기거나 재고로 회수해 주세요.'; end if;
  blocked := public.can_receive(target_agent);
  if blocked is not null then raise exception '%', blocked; end if;
  update businesses
     set assigned_to = target_agent, assigned_by = auth.uid(), assigned_at = now()
   where id = biz_id;
end $$;

-- ── RPC: 배분 회수 (재고로 되돌리기) ──
create or replace function public.return_to_pool(biz_id uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mgr() then raise exception '권한이 없습니다'; end if;
  update businesses set assigned_to = null, assigned_at = null, status = '재고',
                        next_action_date = null
   where id = biz_id;
end $$;

-- ── RPC: 상태·예정일 변경 (담당 팀장 + 관리자) ──
create or replace function public.set_status(biz_id uuid, new_status text, next_date date)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from businesses b where b.id = biz_id
                 and (public.is_mgr() or b.assigned_to = auth.uid())) then
    raise exception '권한이 없습니다';
  end if;
  if new_status is null or new_status not in ('배분됨','연락중','미팅예정','미팅완료','계약','보류','탈락') then
    raise exception '잘못된 상태입니다';
  end if;
  update businesses
     set status = new_status, next_action_date = next_date,
         status_changed_at = case when status <> new_status then now() else status_changed_at end
   where id = biz_id;
end $$;

-- ── RPC: 메모 수정 (담당 팀장 + 관리자) ──
create or replace function public.set_memo(biz_id uuid, new_memo text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from businesses b where b.id = biz_id
                 and (public.is_mgr() or b.assigned_to = auth.uid())) then
    raise exception '권한이 없습니다';
  end if;
  update businesses set memo = coalesce(new_memo, '') where id = biz_id;
end $$;

-- ── RPC: 총괄의 비밀번호 재설정 ──
create or replace function public.reset_staff_password(target_id uuid, new_password text)
returns void language plpgsql security definer set search_path = public, extensions, auth as $$
begin
  if not public.is_master() then raise exception '총괄만 사용할 수 있습니다'; end if;
  if length(new_password) < 6 then raise exception '비밀번호는 6자 이상이어야 합니다'; end if;
  update auth.users
     set encrypted_password = extensions.crypt(new_password, extensions.gen_salt('bf'))
   where id = target_id;
end $$;

-- ── 실시간 반영 ──
do $$ begin
  alter publication supabase_realtime add table public.businesses;
exception when duplicate_object then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.visits;
exception when duplicate_object then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.comments;
exception when duplicate_object then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.profiles;
exception when duplicate_object then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.events;
exception when duplicate_object then null; end $$;
do $$ begin
  alter publication supabase_realtime add table public.reports;
exception when duplicate_object then null; end $$;

-- ── 마지막: 역할 지정 (해당 이메일로 먼저 회원가입한 뒤 실행) ──
update public.profiles set role = 'master'
where id = (select id from auth.users where email = 'seowol1002@naver.com');
-- 지점장(이석현) 이메일로 바꿔서 실행:
-- update public.profiles set role = 'manager'
-- where id = (select id from auth.users where email = '지점장이메일@example.com');
