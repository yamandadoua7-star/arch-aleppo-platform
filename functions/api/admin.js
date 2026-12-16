import {
  addAudit, cleanText, computeCodeLookup, getEnvConfig, hashSecret, hasPerm,
  isValidHttpUrl, jsonRes, normalizeCode, requireSession, sbFetch,
  verifySameOrigin, verifySecret
} from './_lib/security.js';

function sanitizeCatalog(payload) {
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.programs)) {
    throw new Error('بنية البيانات غير صالحة');
  }
  const programs = payload.programs.slice(0, 100).map(p => ({
    id: cleanText(p.id, 64),
    name: cleanText(p.name, 120),
    subtitle: cleanText(p.subtitle, 220),
    cover: isValidHttpUrl(p.cover) ? p.cover.trim() : 'banner_3dsmax.jpg',
    keywords: cleanText(p.keywords, 300),
    roadmap: {
      steps: Array.isArray(p.roadmap && p.roadmap.steps)
        ? p.roadmap.steps.slice(0, 30).map(s => ({ label: cleanText(s.label, 80), text: cleanText(s.text, 800) }))
        : [],
      note: cleanText(p.roadmap && p.roadmap.note, 600)
    }
  }));

  const courses = (Array.isArray(payload.courses) ? payload.courses : []).slice(0, 500).map(c => ({
    id: cleanText(c.id, 64),
    title: cleanText(c.title, 180),
    track: cleanText(c.track, 64),
    trackName: cleanText(c.trackName, 120),
    desc: cleanText(c.desc, 600),
    url: isValidHttpUrl(c.url) ? c.url.trim() : '',
    lang: cleanText(c.lang, 30) || 'عربي',
    level: cleanText(c.level, 30) || 'مبتدئ',
    imgKey: isValidHttpUrl(c.imgKey) ? c.imgKey.trim() : 'banner_3dsmax.jpg',
    embedType: ['playlist', 'channel', 'external'].includes(c.embedType) ? c.embedType : 'external',
    playlistId: cleanText(c.playlistId, 120),
    channelHandle: cleanText(c.channelHandle, 120),
    extraLink: c.extraLink && isValidHttpUrl(c.extraLink.url)
      ? { label: cleanText(c.extraLink.label, 80) || 'رابط إضافي', url: c.extraLink.url.trim() }
      : null,
    sections: Array.isArray(c.sections) ? c.sections.slice(0, 50) : []
  }));

  const ai_tools = (Array.isArray(payload.ai_tools) ? payload.ai_tools : []).slice(0, 200).map(t => ({
    id: cleanText(t.id, 64),
    title: cleanText(t.title, 120),
    category: cleanText(t.category, 80),
    pricing: cleanText(t.pricing, 60),
    url: isValidHttpUrl(t.url) ? t.url.trim() : '',
    desc: cleanText(t.desc, 400)
  }));

  const channels = (Array.isArray(payload.channels) ? payload.channels : []).slice(0, 200).map(ch => ({
    id: cleanText(ch.id, 64),
    title: cleanText(ch.title, 120),
    type: cleanText(ch.type, 80),
    url: isValidHttpUrl(ch.url) ? ch.url.trim() : '',
    desc: cleanText(ch.desc, 400)
  }));

  const custom_sections = (Array.isArray(payload.custom_sections) ? payload.custom_sections : []).slice(0, 30).map(s => ({
    id: cleanText(s.id, 64),
    title: cleanText(s.title, 120),
    shortTitle: cleanText(s.shortTitle, 40),
    icon: cleanText(s.icon, 30) || 'layers',
    subtitle: cleanText(s.subtitle, 240),
    hidden: Boolean(s.hidden),
    items: (Array.isArray(s.items) ? s.items : []).slice(0, 200).map(it => ({
      id: cleanText(it.id, 64),
      title: cleanText(it.title, 120),
      category: cleanText(it.category, 80),
      badge: cleanText(it.badge, 60),
      url: isValidHttpUrl(it.url) ? it.url.trim() : '',
      desc: cleanText(it.desc, 500)
    }))
  }));

  return {
    programs,
    courses,
    ai_tools,
    channels,
    custom_sections,
    announcement: cleanText(payload.announcement, 500),
    suggestions: []
  };
}

export async function onRequestGet({ request, env }) {
  const { user, error } = await requireSession(request, env);
  if (error) return error;

  try {
    const out = { user };
    const stateRows = await sbFetch(env, 'platform_state?id=eq.main&select=payload,updated_at');
    const st = Array.isArray(stateRows) ? stateRows[0] : null;
    out.catalog = (st && st.payload && Array.isArray(st.payload.programs)) ? st.payload : null;
    out.catalogUpdatedAt = st ? st.updated_at : null;

    if (hasPerm(user, 'view_analytics')) {
      const [dailyRows, counterRows, auditRows] = await Promise.all([
        sbFetch(env, 'analytics_daily?select=day,visits&order=day.desc&limit=60'),
        sbFetch(env, 'analytics_counters?select=kind,item_key,count&order=count.desc&limit=200'),
        sbFetch(env, 'audit_logs?select=actor,role,action,target,created_at&order=id.desc&limit=30')
      ]);

      const dailyVisits = {};
      let totalVisits = 0;
      for (const r of (dailyRows || [])) {
        dailyVisits[r.day] = r.visits;
        totalVisits += Number(r.visits || 0);
      }
      const courseViews = {}, programViews = {}, itemClicks = {}, searches = {};
      for (const c of (counterRows || [])) {
        if (c.kind === 'course') courseViews[c.item_key] = c.count;
        else if (c.kind === 'program') programViews[c.item_key] = c.count;
        else if (c.kind === 'click') itemClicks[c.item_key] = c.count;
        else if (c.kind === 'search') searches[c.item_key] = c.count;
      }
      out.analytics = { totalVisits, dailyVisits, courseViews, programViews, itemClicks, searches };
      out.audits = (auditRows || []).map(a => ({
        actor: a.actor, role: a.role, action: a.action, target: a.target,
        time: new Date(a.created_at).toLocaleString('ar-SY', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
      }));
    }

    if (hasPerm(user, 'manage_announcements')) {
      const sugRows = await sbFetch(env, 'suggestions?select=id,title,url,note,created_at&order=id.desc&limit=100');
      out.suggestions = sugRows || [];
    }

    if (hasPerm(user, 'analytics') || user.role === 'owner') {
      try {
        let stRows;
        try {
          try {
            stRows = await sbFetch(env, 'student_users?select=id,name,email,avatar,google_sub,disabled,device_info,geo_location,created_at,updated_at,progress&order=created_at.desc&limit=200');
          } catch {
            stRows = await sbFetch(env, 'student_users?select=id,name,email,avatar,google_sub,disabled,created_at,updated_at,progress&order=created_at.desc&limit=200');
          }
        } catch {
          stRows = await sbFetch(env, 'student_users?select=id,name,email,avatar,google_sub,created_at,updated_at,progress&order=created_at.desc&limit=200');
        }
        out.students = Array.isArray(stRows) ? stRows.map(s => ({
          id: s.id,
          name: s.name,
          email: s.email,
          avatar: s.avatar || '',
          isGoogle: Boolean(s.google_sub),
          disabled: Boolean(s.disabled),
          device_info: s.device_info || '',
          geo_location: s.geo_location || '',
          created_at: s.created_at,
          updated_at: s.updated_at,
          completedCount: Array.isArray(s.progress?.completed) ? s.progress.completed.length : 0,
          lessonsCount: s.progress?.lessons && typeof s.progress.lessons === 'object' ? Object.keys(s.progress.lessons).length : 0
        })) : [];
      } catch {
        out.students = [];
      }
    }

    if (user.role === 'owner') {
      const teamRows = await sbFetch(env, 'admin_users?role=eq.admin&select=id,name,code_hint,perms,disabled,created_at&order=created_at.desc');
      out.admins = (teamRows || []).map(a => {
        const cleanPerms = { ...(a.perms || {}) };
        delete cleanPerms._lk;
        return { ...a, perms: cleanPerms };
      });
    }

    return jsonRes(out, 200);
  } catch {
    return jsonRes({ error: 'تعذر تحميل بيانات الإدارة' }, 500);
  }
}

export async function onRequestPost({ request, env }) {
  if (!verifySameOrigin(request)) return jsonRes({ error: 'طلب غير مصرح به' }, 403);
  const { user, error } = await requireSession(request, env);
  if (error) return error;

  let body;
  try { body = await request.json(); } catch { return jsonRes({ error: 'طلب غير صالح' }, 400); }
  const action = cleanText(body && body.action, 40);
  const cfg = getEnvConfig(env);

  try {
    if (action === 'save_catalog') {
      const scope = cleanText(body.scope, 40);
      const needed = {
        programs: 'manage_programs',
        courses_add: 'add_courses',
        courses_del: 'delete_courses',
        sections: 'manage_sections',
        ai_channels: 'manage_ai_channels',
        announcements: 'manage_announcements',
        backup: 'owner_only'
      }[scope] || 'owner_only';

      if (needed === 'owner_only' ? user.role !== 'owner' : !hasPerm(user, needed)) {
        return jsonRes({ error: 'لا تملك صلاحية تنفيذ هذا الإجراء' }, 403);
      }

      // Optimistic Concurrency Control — prevents silent overwrite when 2 admins edit concurrently
      const expected = cleanText(body.expectedUpdatedAt, 64);
      if (expected && scope !== 'backup') {
        const curRows = await sbFetch(env, 'platform_state?id=eq.main&select=updated_at');
        const curAt = Array.isArray(curRows) && curRows[0] ? curRows[0].updated_at : null;
        if (curAt && curAt !== expected) {
          return jsonRes({
            error: 'قام مشرف آخر بتعديل البيانات قبل لحظات. تم تحديث نسختك تلقائياً — يرجى إعادة الحفظ.',
            conflict: true
          }, 409);
        }
      }

      const cleanPayload = sanitizeCatalog(body.payload);
      const newUpdatedAt = new Date().toISOString();
      await sbFetch(env, 'platform_state', {
        method: 'POST',
        headers: { 'Prefer': 'resolution=merge-duplicates' },
        body: { id: 'main', payload: cleanPayload, updated_at: newUpdatedAt, updated_by: user.name }
      });
      if (body.auditAction) await addAudit(env, user, body.auditAction, body.auditTarget || '');
      return jsonRes({ ok: true, catalog: cleanPayload, catalogUpdatedAt: newUpdatedAt }, 200);
    }

    if (action === 'delete_suggestion') {
      if (!hasPerm(user, 'manage_announcements')) return jsonRes({ error: 'غير مصرح' }, 403);
      const id = Number(body.id);
      if (!Number.isInteger(id)) return jsonRes({ error: 'معرّف غير صالح' }, 400);
      await sbFetch(env, `suggestions?id=eq.${id}`, { method: 'DELETE' });
      await addAudit(env, user, 'حذف اقتراح', `#${id}`);
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'reset_analytics') {
      if (user.role !== 'owner') return jsonRes({ error: 'هذا الإجراء للمالك فقط' }, 403);
      await Promise.all([
        sbFetch(env, 'analytics_daily?visits=gte.0', { method: 'DELETE' }),
        sbFetch(env, 'analytics_counters?count=gte.0', { method: 'DELETE' })
      ]);
      await addAudit(env, user, 'تصفير الإحصائيات', 'الكل');
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'save_admin') {
      if (user.role !== 'owner') return jsonRes({ error: 'هذا الإجراء للمالك فقط' }, 403);
      const name = cleanText(body.name, 80);
      const rawCode = normalizeCode(body.code || '', true);
      const perms = body.perms && typeof body.perms === 'object' ? { ...body.perms } : {};
      delete perms._lk;
      const editId = cleanText(body.id, 64);

      if (!name) return jsonRes({ error: 'يرجى إدخال اسم المشرف' }, 400);
      if (!editId && rawCode.length < 4) return jsonRes({ error: 'كود الدخول يجب أن يكون 4 أحرف على الأقل' }, 400);

      if (editId) {
        const existing = await sbFetch(env, `admin_users?id=eq.${encodeURIComponent(editId)}&select=perms`);
        const prevLk = Array.isArray(existing) && existing[0] && existing[0].perms ? existing[0].perms._lk : null;
        if (prevLk) perms._lk = prevLk;
        const patch = { name, perms, updated_at: new Date().toISOString() };
        if (rawCode && rawCode.length >= 4) {
          const { hash, salt } = await hashSecret(rawCode);
          patch.code_hash = hash;
          patch.code_salt = salt;
          patch.code_hint = rawCode.slice(0, 3) + '•••' + rawCode.slice(-2);
          patch.perms._lk = await computeCodeLookup(rawCode, cfg.secret);
        }
        await sbFetch(env, `admin_users?id=eq.${encodeURIComponent(editId)}&role=eq.admin`, { method: 'PATCH', body: patch });
        await addAudit(env, user, 'تعديل مشرف', name);
      } else {
        const { hash, salt } = await hashSecret(rawCode);
        const hint = rawCode.length > 5 ? rawCode.slice(0, 3) + '•••' + rawCode.slice(-2) : '••••';
        perms._lk = await computeCodeLookup(rawCode, cfg.secret);
        await sbFetch(env, 'admin_users', {
          method: 'POST',
          body: {
            id: 'adm_' + Date.now().toString(36),
            role: 'admin',
            name,
            code_hint: hint,
            code_hash: hash,
            code_salt: salt,
            perms,
            disabled: false
          }
        });
        await addAudit(env, user, 'إضافة مشرف جديد', name);
      }
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'toggle_admin') {
      if (user.role !== 'owner') return jsonRes({ error: 'هذا الإجراء للمالك فقط' }, 403);
      const id = cleanText(body.id, 64);
      const disabled = Boolean(body.disabled);
      await sbFetch(env, `admin_users?id=eq.${encodeURIComponent(id)}&role=eq.admin`, {
        method: 'PATCH',
        body: { disabled, updated_at: new Date().toISOString() }
      });
      await addAudit(env, user, disabled ? 'إيقاف مشرف' : 'تفعيل مشرف', id);
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'delete_admin') {
      if (user.role !== 'owner') return jsonRes({ error: 'هذا الإجراء للمالك فقط' }, 403);
      const id = cleanText(body.id, 64);
      await sbFetch(env, `admin_users?id=eq.${encodeURIComponent(id)}&role=eq.admin`, { method: 'DELETE' });
      await addAudit(env, user, 'حذف مشرف', id);
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'toggle_student_disabled') {
      if (user.role !== 'owner' && !hasPerm(user, 'team')) return jsonRes({ error: 'صلاحية غير كافية' }, 403);
      const id = cleanText(body.id, 60);
      const disabled = Boolean(body.disabled);
      if (!id) return jsonRes({ error: 'معرف الطالب غير صالح' }, 400);
      let nextTv = 2;
      try {
        const cur = await sbFetch(env, `student_users?id=eq.${encodeURIComponent(id)}&select=token_version`);
        if (Array.isArray(cur) && cur[0]) nextTv = Number(cur[0].token_version || 1) + 1;
      } catch {}
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: { disabled, token_version: nextTv, updated_at: new Date().toISOString() }
      });
      await addAudit(env, user, disabled ? 'تعطيل حساب طالب' : 'تفعيل حساب طالب', id);
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'reset_student_password') {
      if (user.role !== 'owner' && !hasPerm(user, 'team')) return jsonRes({ error: 'صلاحية غير كافية' }, 403);
      const id = cleanText(body.id, 60);
      if (!id) return jsonRes({ error: 'معرف الطالب غير صالح' }, 400);
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
      const rnd = new Uint8Array(10);
      crypto.getRandomValues(rnd);
      const tempPassword = [...rnd].map(b => chars[b % chars.length]).join('');
      const { hash, salt } = await hashSecret(tempPassword);
      let nextTv = 2;
      try {
        const cur = await sbFetch(env, `student_users?id=eq.${encodeURIComponent(id)}&select=token_version`);
        if (Array.isArray(cur) && cur[0]) nextTv = Number(cur[0].token_version || 1) + 1;
      } catch {}
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: { pass_hash: hash, pass_salt: salt, token_version: nextTv, updated_at: new Date().toISOString() }
      });
      await addAudit(env, user, 'إعادة تعيين كلمة مرور طالب', id);
      return jsonRes({ ok: true, tempPassword }, 200);
    }

    if (action === 'delete_student') {
      if (user.role !== 'owner') return jsonRes({ error: 'هذه الصلاحية للمالك فقط' }, 403);
      const id = cleanText(body.id, 60);
      if (!id) return jsonRes({ error: 'معرف الطالب غير صالح' }, 400);
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(id)}`, { method: 'DELETE' });
      await addAudit(env, user, 'حذف حساب طالب', id);
      return jsonRes({ ok: true }, 200);
    }

    if (action === 'change_owner_password') {
      if (user.role !== 'owner') return jsonRes({ error: 'هذا الإجراء للمالك فقط' }, 403);
      const oldP = normalizeCode(body.oldPass || '', false);
      const newP = normalizeCode(body.newPass || '', false);
      if (newP.length < 6) return jsonRes({ error: 'كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل' }, 400);

      const rows = await sbFetch(env, 'admin_users?id=eq.owner&select=code_hash,code_salt');
      const owner = Array.isArray(rows) ? rows[0] : null;
      if (!owner || !(await verifySecret(oldP, owner.code_hash, owner.code_salt))) {
        return jsonRes({ error: 'كلمة المرور الحالية غير صحيحة' }, 401);
      }
      const { hash, salt } = await hashSecret(newP);
      await sbFetch(env, 'admin_users?id=eq.owner', {
        method: 'PATCH',
        body: { code_hash: hash, code_salt: salt, token_version: Math.floor(Date.now() / 1000) % 1000000, updated_at: new Date().toISOString() }
      });
      await addAudit(env, user, 'تغيير رمز المالك', 'تم التحديث بأمان');
      return jsonRes({ ok: true }, 200);
    }

    return jsonRes({ error: 'إجراء غير معروف' }, 400);
  } catch (err) {
    return jsonRes({ error: err && err.message === 'بنية البيانات غير صالحة' ? err.message : 'حدث خطأ أثناء التنفيذ' }, 500);
  }
}
